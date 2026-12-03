package it.tesifhe.varco.camera

import android.graphics.Bitmap
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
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
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Back-camera QR scanning. `onCode` returns true to stop scanning, false to keep looking. Wrap it
 * in [CameraPermissionGate]: it binds the camera without asking.
 */
@Composable
fun QrScanner(modifier: Modifier, ignored: String? = null, onCode: (String) -> Boolean, onError: (Throwable) -> Unit, onRecovered: () -> Unit = {}) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current
    val currentOnCode = rememberUpdatedState(onCode)
    val currentOnError = rememberUpdatedState(onError)
    val currentOnRecovered = rememberUpdatedState(onRecovered)
    // A TextureView (COMPATIBLE): it fades with the form, where a SurfaceView would stay opaque.
    val view = remember { PreviewView(context).apply {
        scaleType = PreviewView.ScaleType.FILL_CENTER
        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
    } }
    AndroidView(factory = { view }, modifier = modifier)
    DisposableEffect(lifecycle) {
        val executor = Executors.newSingleThreadExecutor()
        val delivered = AtomicBoolean(false)
        // A code to skip from the start (the invite just accepted) is treated like a rejected one.
        val rejected = java.util.concurrent.atomic.AtomicReference(ignored)
        var unseen = 0 // Analyzer thread only.
        // The code to skip expires only once it has been seen, or after the camera has settled: the
        // first frames (focus, exposure) read nothing even with it in frame.
        var boundAt = 0L // Analyzer thread only: the first frame, once the camera is actually bound.
        var settled = ignored == null // Analyzer thread only.
        val reader = QRCodeReader()
        val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
        val preview = Preview.Builder().build().apply { surfaceProvider = view.surfaceProvider }
        val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
        analysis.setAnalyzer(executor) { image ->
            try {
                if (!delivered.get()) {
                    // The Y plane alone is the luminance ZXing needs.
                    val plane = image.planes[0]
                    val bytes = ByteArray(plane.buffer.remaining()).also { plane.buffer.get(it) }
                    val source = PlanarYUVLuminanceSource(bytes, plane.rowStride, image.height, 0, 0,
                        image.width, image.height, false)
                    val text = runCatching { reader.decode(BinaryBitmap(HybridBinarizer(source)), hints).text }.getOrNull()
                    // A code that is not an invite is reported once, then scanning resumes; while the
                    // same code stays in frame it is not reported again.
                    // Out of frame for a while (about a second of frames without it): it can be reported again.
                    if (boundAt == 0L) boundAt = android.os.SystemClock.elapsedRealtime()
                    if (text == rejected.get()) { unseen = 0; settled = true }
                    else if ((settled || android.os.SystemClock.elapsedRealtime() - boundAt > 2_000) && ++unseen > 8) rejected.set(null)
                    if (text != null && text != rejected.get() && delivered.compareAndSet(false, true)) {
                        val main = android.os.Handler(android.os.Looper.getMainLooper())
                        main.post {
                            if (!currentOnCode.value(text)) {
                                rejected.set(text)
                                main.postDelayed({ delivered.set(false) }, 1_500)
                            }
                        }
                    }
                }
            } finally { image.close() }
        }
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        // The provider can arrive after the scanner has already left the screen: it must not bind then.
        var disposed = false
        var cameraState: androidx.lifecycle.LiveData<androidx.camera.core.CameraState>? = null
        // Taken by another app, disabled, or failing later: said, like the face camera does. A camera
        // in use comes back by itself once released, and says so.
        val observer = androidx.lifecycle.Observer<androidx.camera.core.CameraState> { state ->
            val error = state.error
            if (error == null) {
                if (state.type == androidx.camera.core.CameraState.Type.OPEN) currentOnRecovered.value()
            } else if (error.type == androidx.camera.core.CameraState.ErrorType.CRITICAL ||
                error.code == androidx.camera.core.CameraState.ERROR_CAMERA_IN_USE ||
                error.code == androidx.camera.core.CameraState.ERROR_MAX_CAMERAS_IN_USE ||
                error.code == androidx.camera.core.CameraState.ERROR_CAMERA_DISABLED) {
                currentOnError.value(IllegalStateException("camera ${error.code}"))
            }
        }
        future.addListener({
            if (disposed) return@addListener
            runCatching {
                provider = future.get()
                provider!!.unbindAll()
                val camera = provider!!.bindToLifecycle(lifecycle, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                cameraState = camera.cameraInfo.cameraState.also { it.observe(lifecycle, observer) }
            }.onFailure { currentOnError.value(it) }
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            disposed = true
            cameraState?.removeObserver(observer)
            analysis.clearAnalyzer()
            provider?.unbind(preview, analysis)
            executor.shutdown()
        }
    }
}

/** High error correction keeps the code readable under the centred mark, as on iOS. */
fun qrBitmap(text: String, size: Int = 720): Bitmap {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size,
        mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.H, EncodeHintType.MARGIN to 1))
    val pixels = IntArray(size * size) { if (matrix[it % size, it / size]) -0x1000000 else -0x1 }
    return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
}
