package it.tesifhe.varco.camera

import android.graphics.Matrix
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.util.Size
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.UseCaseGroup
import androidx.camera.core.resolutionselector.AspectRatioStrategy
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.Executors

/** The camera cannot be used at all; [byPolicy] when a device policy turned it off. */
class CameraUnavailableException(val byPolicy: Boolean, message: String) : Exception(message)

@Composable
fun CameraPreview(modifier: Modifier, capture: FaceCapture?, onError: (Throwable) -> Unit) {
    val context = LocalContext.current
    // Debug builds on the emulator: a public portrait in place of the camera (EmulatorPortrait).
    val portrait = remember { EmulatorPortrait.load(context) }
    if (portrait != null) {
        EmulatorPortraitPreview(modifier, portrait, capture)
        return
    }
    val lifecycle = LocalLifecycleOwner.current
    val currentOnError = rememberUpdatedState(onError)
    // A TextureView (COMPATIBLE): it fades with the overlay, where a SurfaceView would stay opaque.
    val previewView = remember { PreviewView(context).apply {
        scaleType = PreviewView.ScaleType.FILL_CENTER
        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
    } }
    AndroidView(factory = { previewView }, modifier = modifier)
    DisposableEffect(lifecycle, capture) {
        val executor = Executors.newSingleThreadExecutor()
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        var camera: Camera? = null
        var disposed = false
        // Explicit sizes keep preview + analysis within what limited cameras can stream together.
        fun around(width: Int, height: Int) = ResolutionSelector.Builder()
            .setAspectRatioStrategy(AspectRatioStrategy.RATIO_4_3_FALLBACK_AUTO_STRATEGY)
            .setResolutionStrategy(ResolutionStrategy(Size(width, height),
                ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER))
            .build()
        val preview = Preview.Builder().setResolutionSelector(around(1280, 960)).build()
            .apply { surfaceProvider = previewView.surfaceProvider }
        val analysis = ImageAnalysis.Builder()
            .setResolutionSelector(around(640, 480))
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_RGBA_8888)
            .build()
        analysis.setAnalyzer(executor) { image ->
            var raw: android.graphics.Bitmap? = null
            var upright: android.graphics.Bitmap? = null
            try {
                if (capture != null) {
                    val converted = image.toBitmap()
                    raw = converted
                    // The view port crops analysis to what the preview shows, so the oval and the
                    // position checks describe the same picture.
                    val crop = image.cropRect.takeIf { !it.isEmpty && it.right <= converted.width && it.bottom <= converted.height }
                        ?: android.graphics.Rect(0, 0, converted.width, converted.height)
                    val rotation = image.imageInfo.rotationDegrees
                    val whole = crop.width() == converted.width && crop.height() == converted.height
                    val adjusted = if (rotation == 0 && whole) converted else android.graphics.Bitmap.createBitmap(
                        converted, crop.left, crop.top, crop.width(), crop.height(),
                        Matrix().apply { postRotate(rotation.toFloat()) }, true,
                    )
                    upright = adjusted
                    // Where the crop sits in the camera's frame, to find the face on a depth camera.
                    val geometry = FaceDepthMath.uprightGeometry(crop.left / converted.width.toFloat(),
                        crop.top / converted.height.toFloat(), crop.right / converted.width.toFloat(),
                        crop.bottom / converted.height.toFloat(), rotation)
                    // Analysis pixels stay unmirrored. PreviewView mirrors the front preview only.
                    capture.analyze(adjusted, geometry)
                }
            } catch (error: Throwable) { ContextCompat.getMainExecutor(context).execute { currentOnError.value(error) } }
            finally {
                if (upright !== raw) upright?.recycle()
                raw?.recycle()
                image.close()
            }
        }
        // The system reports open and runtime problems as camera states, not exceptions.
        val stateObserver = androidx.lifecycle.Observer<CameraState> { state ->
            val error = state.error
            when {
                error == null -> if (state.type == CameraState.Type.OPEN) capture?.pause(false)
                error.code == CameraState.ERROR_CAMERA_DISABLED -> currentOnError.value(CameraUnavailableException(true,
                    "La fotocamera è disattivata da un criterio del dispositivo, ad esempio del profilo di lavoro."))
                error.type == CameraState.ErrorType.RECOVERABLE -> capture?.pause(true)
                else -> currentOnError.value(CameraUnavailableException(false,
                    "La fotocamera si è interrotta per un errore. Riprova."))
            }
        }
        // A front depth camera, where the phone has one that can stream next to the colour camera
        // (FrontDepthStream): best effort, the capture works the same without it.
        var depthStream: FrontDepthStream? = null
        fun openDepth() {
            if (disposed || capture == null || depthStream != null) return
            depthStream = runCatching { FrontDepthStream.open(context) }.getOrNull()
            capture.depth = depthStream
        }
        fun closeDepth() {
            capture?.depth = null
            depthStream?.close()
            depthStream = null
        }
        // Back in the foreground the hold starts over instead of resuming with old frames.
        val lifecycleObserver = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_STOP -> { capture?.reset(); closeDepth() }
                Lifecycle.Event.ON_START -> if (camera != null) openDepth()
                else -> {}
            }
        }
        lifecycle.lifecycle.addObserver(lifecycleObserver)
        // The display rotation the use cases follow: a turn that does not recreate the activity (180°, or
        // 90° in a window on a large screen) would leave frames upside down or sideways.
        var boundRotation: Int? = null
        fun bind() {
            if (disposed) return
            boundRotation = previewView.display?.rotation
            runCatching {
                val cameras = future.get()
                provider = cameras
                // Binding adds to what this lifecycle already holds; only one camera user is
                // ever active (face or QR), so release any previous use cases first.
                cameras.unbindAll()
                val group = UseCaseGroup.Builder().addUseCase(preview).addUseCase(analysis)
                previewView.viewPort?.let(group::setViewPort)
                camera = cameras.bindToLifecycle(lifecycle, CameraSelector.DEFAULT_FRONT_CAMERA, group.build()).also {
                    it.cameraInfo.cameraState.observe(lifecycle, stateObserver)
                }
                openDepth()
            }.onFailure { currentOnError.value(it) }
        }
        // The view port exists once the preview has a size.
        future.addListener({ previewView.post { bind() } }, ContextCompat.getMainExecutor(context))
        // CameraX (orientation, unlocked): follow display changes the activity does not see.
        val displays = context.getSystemService(DisplayManager::class.java)
        val displayListener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {}
            override fun onDisplayRemoved(displayId: Int) {}
            override fun onDisplayChanged(displayId: Int) {
                val display = previewView.display ?: return
                val bound = boundRotation
                if (display.displayId != displayId || camera == null || bound == null || display.rotation == bound) return
                // The hold starts over: its frames were taken the other way up.
                capture?.reset()
                if ((display.rotation - bound) % 2 == 0) {
                    // Upside down: the centred crop is the same, so retargeting is enough.
                    boundRotation = display.rotation
                    preview.targetRotation = display.rotation
                    analysis.targetRotation = display.rotation
                } else bind() // A quarter turn changes the crop: bound again with the new view port.
            }
        }
        displays.registerDisplayListener(displayListener, Handler(Looper.getMainLooper()))
        onDispose {
            disposed = true
            closeDepth()
            displays.unregisterDisplayListener(displayListener)
            lifecycle.lifecycle.removeObserver(lifecycleObserver)
            camera?.cameraInfo?.cameraState?.removeObserver(stateObserver)
            analysis.clearAnalyzer()
            provider?.unbind(preview, analysis)
            executor.shutdown()
            // Not paused for the next capture: its camera starts afresh.
            capture?.pause(false)
            capture?.reset()
        }
    }
}
