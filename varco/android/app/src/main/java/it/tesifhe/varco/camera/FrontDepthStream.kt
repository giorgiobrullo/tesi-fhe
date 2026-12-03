package it.tesifhe.varco.camera

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraMetadata
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference

/**
 * A front depth camera opened next to CameraX's colour camera, for [FaceDepthMath]. Only a camera
 * that offers `DEPTH_OUTPUT` without being a regular colour camera qualifies: one camera can't be
 * shared with CameraX, which has no depth stream. If none exists, [open] returns null and the check
 * does not run. If the system refuses to open it (some phones stream one camera at a time),
 * [active] turns false and the capture goes on without it.
 */
class FrontDepthStream private constructor(private val manager: CameraManager, private val id: String,
                                           private val width: Int, private val height: Int) : DepthSource {
    private val thread = HandlerThread("varco-depth").also { it.start() }
    private val handler = Handler(thread.looper)
    private val frame = AtomicReference<DepthFrame?>(null)
    private val reader = ImageReader.newInstance(width, height, ImageFormat.DEPTH16, 2)
    @Volatile private var device: CameraDevice? = null
    @Volatile private var session: CameraCaptureSession? = null
    @Volatile override var active = true
        private set
    @Volatile private var closed = false

    override fun latest(): DepthFrame? = frame.get()

    @SuppressLint("MissingPermission") // The capture screen only exists once the camera permission is granted.
    private fun start() {
        reader.setOnImageAvailableListener({ source ->
            val image = runCatching { source.acquireLatestImage() }.getOrNull() ?: return@setOnImageAvailableListener
            try {
                val plane = image.planes[0]
                val buffer = plane.buffer.asShortBuffer()
                val rowShorts = plane.rowStride / 2
                val samples = ShortArray(image.width * image.height)
                for (y in 0 until image.height) {
                    buffer.position(y * rowShorts)
                    buffer.get(samples, y * image.width, image.width)
                }
                frame.set(DepthFrame(image.width, image.height, samples, SystemClock.elapsedRealtime()))
            } catch (_: Throwable) {
                // A malformed frame gives no reading; the check waits for the next one.
            } finally { image.close() }
        }, handler)
        runCatching {
            manager.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (closed) { camera.close(); return }
                    device = camera
                    configure(camera)
                }
                override fun onDisconnected(camera: CameraDevice) { fail(camera) }
                override fun onError(camera: CameraDevice, error: Int) { fail(camera) }
            }, handler)
        }.onFailure { active = false }
    }

    private fun configure(camera: CameraDevice) {
        val callback = object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(created: CameraCaptureSession) {
                if (closed) { created.close(); return }
                session = created
                runCatching {
                    val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply { addTarget(reader.surface) }
                    created.setRepeatingRequest(request.build(), null, handler)
                }.onFailure { fail(camera) }
            }
            override fun onConfigureFailed(created: CameraCaptureSession) { fail(camera) }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= 28) {
                val executor = Executor { handler.post(it) }
                camera.createCaptureSession(SessionConfiguration(SessionConfiguration.SESSION_REGULAR,
                    listOf(OutputConfiguration(reader.surface)), executor, callback))
            } else {
                @Suppress("DEPRECATION")
                camera.createCaptureSession(listOf(reader.surface), callback, handler)
            }
        }.onFailure { fail(camera) }
    }

    private fun fail(camera: CameraDevice) {
        active = false
        frame.set(null)
        runCatching { camera.close() }
    }

    fun close() {
        closed = true
        active = false
        runCatching { session?.close() }
        runCatching { device?.close() }
        handler.post {
            runCatching { reader.close() }
            thread.quitSafely()
        }
    }

    companion object {
        /** Opens the first front depth-only camera, or returns null when the phone has none. */
        fun open(context: Context): FrontDepthStream? {
            val manager = context.getSystemService(CameraManager::class.java) ?: return null
            val ids = runCatching { manager.cameraIdList }.getOrNull() ?: return null
            for (id in ids) {
                val characteristics = runCatching { manager.getCameraCharacteristics(id) }.getOrNull() ?: continue
                if (characteristics.get(CameraCharacteristics.LENS_FACING) != CameraMetadata.LENS_FACING_FRONT) continue
                val capabilities = characteristics.get(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES) ?: continue
                if (CameraMetadata.REQUEST_AVAILABLE_CAPABILITIES_DEPTH_OUTPUT !in capabilities) continue
                if (CameraMetadata.REQUEST_AVAILABLE_CAPABILITIES_BACKWARD_COMPATIBLE in capabilities) continue
                val sizes = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                    ?.getOutputSizes(ImageFormat.DEPTH16)?.takeIf { it.isNotEmpty() } ?: continue
                // The largest map within about VGA: enough points on a face at arm's length.
                val size = sizes.filter { it.width * it.height <= 640 * 480 }.maxByOrNull { it.width * it.height }
                    ?: sizes.minBy { it.width * it.height }
                return FrontDepthStream(manager, id, size.width, size.height).also { it.start() }
            }
            return null
        }
    }
}
