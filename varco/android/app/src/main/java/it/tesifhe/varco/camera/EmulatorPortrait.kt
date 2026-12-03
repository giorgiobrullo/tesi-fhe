package it.tesifhe.varco.camera

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.RectF
import android.graphics.Shader
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import it.tesifhe.varco.BuildConfig
import it.tesifhe.varco.model.DetectedFace
import it.tesifhe.varco.model.StillImage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Debug builds only: the emulator's camera replaced by a public portrait, as `VARCO_SIMULATOR_PORTRAIT`
 * does on the iOS simulator, for the thesis screenshots. The file `simulator-portrait` in the app's
 * files directory, written with `adb shell run-as` (which only a debuggable build allows), names a
 * bundled portrait (its identity id in `assets/Portraits`) or holds an absolute path to a JPEG. It is
 * read each time the capture screen opens, so the portrait can change between captures. The frames go through the same [FaceCapture] as the camera's (detection, guidance,
 * hold, alignment, embeddings), and everything after the capture runs unchanged.
 */
object EmulatorPortrait {
    private const val FILE = "simulator-portrait"
    /** Analysis frames are this wide, about what the camera's 640×480 analysis gives. */
    private const val FRAME_WIDTH = 720

    fun load(context: Context): Bitmap? {
        if (!BuildConfig.DEBUG) return null
        val value = runCatching { File(context.filesDir, FILE).readText().trim() }.getOrNull()?.takeIf { it.isNotEmpty() } ?: return null
        val bytes = runCatching {
            if (value.startsWith("/")) File(value).readBytes()
            else context.assets.open("Portraits/$value.jpg").use { it.readBytes() }
        }.getOrNull() ?: return null
        return StillImage.decode(bytes)
    }

    /**
     * The picture a phone held at the right distance would give: the face found by the detector is
     * scaled and moved into the oval ([ovalWidth] and the frame in the same units, oval centred), over
     * a blurred, darkened copy of the portrait whose edges the sharp portrait fades into.
     */
    fun frame(portrait: Bitmap, face: DetectedFace?, width: Float, height: Float, ovalWidth: Float): Bitmap {
        val scale = FRAME_WIDTH / width
        val frameWidth = FRAME_WIDTH
        val frameHeight = (height * scale).roundToInt()
        val out = Bitmap.createBitmap(frameWidth, frameHeight, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(out)
        val filtered = Paint(Paint.FILTER_BITMAP_FLAG)

        // Background: the portrait scaled to cover the frame, blurred by a strong downscale.
        val small = Bitmap.createScaledBitmap(portrait, max(1, portrait.width / 28), max(1, portrait.height / 28), true)
        val cover = max(frameWidth / small.width.toFloat(), frameHeight / small.height.toFloat())
        val coverWidth = small.width * cover
        val coverHeight = small.height * cover
        canvas.drawBitmap(small, null, RectF((frameWidth - coverWidth) / 2f, (frameHeight - coverHeight) / 2f,
            (frameWidth + coverWidth) / 2f, (frameHeight + coverHeight) / 2f), filtered)
        small.recycle()
        canvas.drawColor(android.graphics.Color.argb(110, 0, 0, 0))

        // Foreground: the detector box fills about 70% of the oval's height, centred in it.
        val oval = ovalWidth * scale
        val target = if (face != null) RectF(face.box) else null
        val k = if (target != null && target.height() > 0f) 0.70f * 1.32f * oval / target.height()
            else frameWidth / portrait.width.toFloat()
        val centerX = target?.centerX() ?: (portrait.width / 2f)
        val centerY = target?.centerY() ?: (portrait.height / 2f)
        val left = frameWidth / 2f - centerX * k
        val top = frameHeight / 2f - centerY * k
        val destination = RectF(left, top, left + portrait.width * k, top + portrait.height * k)
        val layer = canvas.saveLayer(destination, null)
        canvas.drawBitmap(portrait, null, destination, filtered)
        // The portrait's own edges fade into the background.
        val fade = 0.10f * min(destination.width(), destination.height())
        val erase = Paint().apply { xfermode = PorterDuffXfermode(PorterDuff.Mode.DST_OUT) }
        fun edge(x0: Float, y0: Float, x1: Float, y1: Float, rect: RectF) {
            erase.shader = LinearGradient(x0, y0, x1, y1, 0x00000000, 0xFF000000.toInt(), Shader.TileMode.CLAMP)
            canvas.drawRect(rect, erase)
        }
        with(destination) {
            edge(left + fade, 0f, left, 0f, RectF(left, top, left + fade, bottom))
            edge(right - fade, 0f, right, 0f, RectF(right - fade, top, right, bottom))
            edge(0f, top + fade, 0f, top, RectF(left, top, right, top + fade))
            edge(0f, bottom - fade, 0f, bottom, RectF(left, bottom - fade, right, bottom))
        }
        canvas.restoreToCount(layer)
        return out
    }
}

/**
 * In place of [CameraPreview] when [EmulatorPortrait] is active: shows the composed frame and hands it
 * to the capture about ten times a second, as the camera's analysis would.
 */
@Composable
internal fun EmulatorPortraitPreview(modifier: Modifier, portrait: Bitmap, capture: FaceCapture?) {
    BoxWithConstraints(modifier) {
        val density = LocalDensity.current
        val width = constraints.maxWidth.toFloat()
        val height = constraints.maxHeight.toFloat()
        // The oval of the capture guide, computed as FaceGuide does.
        val oval = with(density) {
            val available = max(height - 360f * this.density, height * 0.4f)
            min(min(width * 0.64f, 300f * this.density), available / 1.32f)
        }
        val frame by produceState<Bitmap?>(null, portrait, width, height, capture) {
            value = withContext(Dispatchers.Default) {
                val face = runCatching { capture?.largestFace(portrait) }.getOrNull()
                EmulatorPortrait.frame(portrait, face, width, height, oval)
            }
        }
        frame?.let { Image(it.asImageBitmap(), null, Modifier.fillMaxSize(), contentScale = ContentScale.FillBounds) }
        DisposableEffect(frame, capture) {
            val current = frame
            if (current == null || capture == null) return@DisposableEffect onDispose { }
            val executor = Executors.newSingleThreadScheduledExecutor()
            executor.scheduleWithFixedDelay({ capture.analyze(current) }, 300, 100, TimeUnit.MILLISECONDS)
            onDispose {
                executor.shutdownNow()
                capture.reset()
            }
        }
    }
}

