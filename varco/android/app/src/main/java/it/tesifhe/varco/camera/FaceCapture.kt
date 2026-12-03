package it.tesifhe.varco.camera

import android.graphics.Bitmap
import android.graphics.RectF
import android.os.SystemClock
import it.tesifhe.varco.model.DetectedFace
import it.tesifhe.varco.model.OnDeviceFacePipeline
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.ceil
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/** What the user should do next; same states and wording as the iOS `FaceGuidance`. */
enum class FaceGuidance(val message: String, val tip: String?) {
    SEARCHING("Porta il volto nell’ovale",
        "Non trovo un volto. Controlla che sia illuminato e non coperto da occhiali da sole, mascherina o capelli."),
    MULTIPLE_FACES("Una persona per volta",
        "Nell’inquadratura ci sono altri volti. Chiedi a chi è dietro di te di spostarsi."),
    MOVE_CLOSER("Avvicinati alla fotocamera",
        "Tieni il dispositivo a circa 40 cm dal viso, più o meno la lunghezza di un avambraccio."),
    MOVE_FARTHER("Allontanati dalla fotocamera",
        "Tieni il dispositivo a circa 40 cm dal viso, più o meno la lunghezza di un avambraccio."),
    CENTER_FACE("Centra il volto nell’ovale",
        "Tieni il dispositivo davanti al viso, con la fotocamera all’altezza degli occhi."),
    LOOK_STRAIGHT("Guarda la fotocamera e tieni la testa dritta",
        "Tieni la fotocamera all’altezza degli occhi e guarda dritto lo schermo, senza inclinare la testa."),
    HOLD_STILL("Non muoverti", null),
    /** The front depth camera sees a flat or bent surface where the face is: a print or a screen. */
    FLAT_IMAGE("Non riesco a leggere la forma del volto",
        "Il sensore frontale misura la forma del volto, quindi foto e schermi non vengono accettati. Se sei davanti alla fotocamera, evita la luce diretta e riprova."),
    /** The front depth camera cannot read the face: sunlight, a covered sensor, or a glossy screen. */
    DEPTH_MISSING("Non riesco a misurare la profondità del volto",
        "Il sensore di profondità accanto alla fotocamera frontale non legge il volto. Evita la luce diretta del sole e controlla che il sensore non sia coperto."),
    MOVEMENT("Movimento rilevato. Non muoverti per continuare.",
        "Appoggia i gomiti su un tavolo o tieni il dispositivo con due mani."),
    /** The system stopped the camera: another app or a call took it. */
    CAMERA_PAUSED("Fotocamera in pausa",
        "La fotocamera si ferma quando un’altra app la sta usando, ad esempio durante una chiamata. Riprende da sola appena torna libera.");

    val isAligned get() = this == HOLD_STILL

    companion object {
        /** Position gate on the detector box and landmarks, normalized to the frame the person sees. */
        fun of(face: DetectedFace?, width: Int, height: Int): FaceGuidance {
            if (face == null) return SEARCHING
            val box = face.box
            val w = box.width() / width
            val h = box.height() / height
            if (!w.isFinite() || !h.isFinite() || w <= 0f || h <= 0f) return SEARCHING
            if (w <= 0.19f || h <= 0.19f) return MOVE_CLOSER
            if (w >= 0.74f) return MOVE_FARTHER
            val x = box.centerX() / width
            val y = box.centerY() / height
            if (x !in 0.25f..0.75f || y !in 0.27f..0.77f) return CENTER_FACE
            if (face.landmarks.size < 3) return LOOK_STRAIGHT
            val (left, right, nose) = face.landmarks
            val eyes = hypot(right.x - left.x, right.y - left.y)
            if (eyes <= 0f) return LOOK_STRAIGHT
            // Roll from the eye line; yaw from how far the nose sits from the eyes' midpoint.
            val roll = abs(atan2(right.y - left.y, abs(right.x - left.x)))
            val yaw = abs(nose.x - (left.x + right.x) / 2f) / eyes
            return if (roll < 0.25f && yaw < 0.25f) HOLD_STILL else LOOK_STRAIGHT
        }
    }
}

data class CaptureProgress(
    val fraction: Float = 0f,
    val guidance: FaceGuidance = FaceGuidance.SEARCHING,
    val secondsRemaining: Int? = null,
    /** A face is there but dimly lit: recognition errs more often in the dark. */
    val lowLight: Boolean = false,
    /** The frames are black: the camera access toggle is off, or the lens is covered. */
    val blankFeed: Boolean = false,
)

/** Three embeddings of one capture, plus a face crop kept only for the local gallery thumbnail. */
/** [heldAt]: when the hold completed (wall clock), so the on-device stage includes the embeddings. */
/** [depth]: the depth check over the hold ([FaceDepthMath]), null where the phone has no front depth camera. */
class CapturedFace(val embeddings: FloatArray, val frames: Int, val portrait: Bitmap?, val heldAt: Long = System.currentTimeMillis(),
                   val depth: FaceDepthSummary? = null)

/** A completed hold waiting for its embeddings; [token] tells whether a reset came meanwhile. */
private class CompletedHold(val crops: List<ByteArray>, val portrait: Bitmap?, val token: Int, val heldAt: Long,
                            val depth: FaceDepthSummary?)

/** The on-device models failed on a frame: not a camera problem, so it is told apart. */
class FaceAnalysisException(cause: Throwable) : Exception(cause)

/**
 * Acquisition gate, not a liveness or anti-spoofing detector. The face must stay aligned for
 * [STABILITY_SECONDS]; a misalignment or a gap in the frames longer than [TOLERATED_GAP_MS]
 * starts over, as on iOS, so a capture never mixes frames from before an interruption. The
 * frames are taken at least [SAMPLE_SPACING_MS] apart and must all lie within [SAMPLE_WINDOW_MS]
 * of the capture; the recognizer reads them only then, so its speed never stretches that window.
 */
class FaceCapture(
    private val pipeline: OnDeviceFacePipeline,
    private val isEnabled: () -> Boolean,
    private val onProgress: (CaptureProgress) -> Unit,
    private val onCaptured: (CapturedFace) -> Unit,
    private val onError: (Throwable) -> Unit,
) {
    private var lastAnalysis = 0L
    /**
     * When the previous analysis ended, and the last aligned one: gaps are measured from there, so a
     * slow model on a slower phone is not mistaken for frames that stopped.
     */
    private var lastEnd = 0L
    private var lastAlignedEnd = 0L
    private var lastAligned = 0L
    private var alignedMillis = 0L
    private var lastBox: RectF? = null
    private var darkSince = 0L
    /** Aligned crops; the recognizer runs on them only once the hold is complete (as on iOS). */
    private val samples = ArrayDeque<Pair<Long, ByteArray>>()
    private var portrait: Bitmap? = null
    private var paused = false
    /** Advanced by every reset: embeddings finished after one are dropped. */
    private var token = 0
    /**
     * A completed hold's embeddings are running. They hold the pipeline, so a frame from a camera opened
     * again meanwhile is dropped rather than waiting for them inside this lock, where the main thread
     * (reset, pause) would wait too.
     */
    private val embedding = java.util.concurrent.atomic.AtomicBoolean(false)
    /** The front depth camera, when the phone has one ([FrontDepthStream]); set by the camera preview. */
    @Volatile var depth: DepthSource? = null
    private val depthReadings = ArrayDeque<Pair<Long, FaceDepthSample>>()
    /** When an aligned face started waiting for depth readings that did not come. */
    private var depthWaitSince = 0L

    /** The largest face in [bitmap]; the emulator portrait uses it to place the face in the oval. */
    fun largestFace(bitmap: Bitmap): DetectedFace? = pipeline.detectFaces(bitmap).maxByOrNull { it.box.width() * it.box.height() }

    @Synchronized
    fun reset() {
        token++
        lastEnd = 0L
        lastAlignedEnd = 0L
        lastAligned = 0L
        alignedMillis = 0L
        lastBox = null
        darkSince = 0L
        samples.clear()
        portrait?.recycle()
        portrait = null
        depthReadings.clear()
        depthWaitSince = 0L
    }

    /** A slip too long: no frame or thumbnail from before it is used. */
    private fun startHoldOver() {
        alignedMillis = 0L
        lastAligned = 0L
        lastAlignedEnd = 0L
        samples.clear()
        portrait?.recycle()
        portrait = null
    }

    /** The system took the camera; the hold starts over once frames come back. */
    @Synchronized
    fun pause(isPaused: Boolean) {
        if (isPaused == paused) return
        paused = isPaused
        reset()
        onProgress(CaptureProgress(guidance = if (isPaused) FaceGuidance.CAMERA_PAUSED else FaceGuidance.SEARCHING))
    }

    /**
     * One analysed frame. The three embeddings of a completed hold run outside the lock, so the
     * main thread (reset on close, background, camera taken) never waits seconds for them.
     */
    fun analyze(bitmap: Bitmap, geometry: FrameGeometry? = null) {
        if (embedding.get()) return
        val hold = step(bitmap, geometry) ?: return
        try {
            val result = FloatArray(hold.crops.size * 512)
            hold.crops.forEachIndexed { index, crop -> pipeline.embedding(crop).copyInto(result, index * 512) }
            val current = synchronized(this) { hold.token == token }
            if (!current) { result.fill(0f); hold.portrait?.recycle(); return }
            onCaptured(CapturedFace(result, hold.crops.size, hold.portrait, hold.heldAt, hold.depth))
        } catch (error: Throwable) {
            hold.portrait?.recycle()
            reset()
            onError(FaceAnalysisException(error))
        } finally {
            embedding.set(false)
        }
    }

    @Synchronized
    private fun step(bitmap: Bitmap, geometry: FrameGeometry?): CompletedHold? {
        if (!isEnabled()) { reset(); return null }
        val now = SystemClock.elapsedRealtime()
        if (now - lastAnalysis < 160) return null
        lastAnalysis = now
        // Frames stopped (screen off, app in the background, camera taken): start over.
        if (lastEnd != 0L && now - lastEnd > TOLERATED_GAP_MS) reset()
        var aligned = false
        try {
            val luminance = meanLuminance(bitmap)
            if (luminance < 0.02f) { if (darkSince == 0L) darkSince = now } else darkSince = 0L
            val blank = darkSince != 0L && now - darkSince > 3_000
            val faces = pipeline.detectFaces(bitmap)
            val face = faces.maxByOrNull { it.box.width() * it.box.height() }
            var guidance = if (faces.size > 1) FaceGuidance.MULTIPLE_FACES else FaceGuidance.of(face, bitmap.width, bitmap.height)
            val previous = lastBox
            lastBox = face?.box?.let(::RectF)
            if (guidance.isAligned && previous != null && face != null && overlap(previous, face.box) < 0.86f) {
                guidance = FaceGuidance.MOVEMENT
            }
            val lowLight = face != null && luminance < LOW_LIGHT
            if (guidance == FaceGuidance.MULTIPLE_FACES) reset()
            // Depth, where the phone has a front depth camera: the readings are taken before the
            // verdict, and without them the capture waits rather than skipping the check (as on iOS).
            val depthSource = depth?.takeIf { it.active }
            if (depthSource != null && face != null && faces.size == 1 && geometry != null) {
                val frame = depthSource.latest()
                if (frame != null && now - frame.timestampMillis <= DEPTH_FRAME_AGE_MS) {
                    measureDepth(frame, face, bitmap, geometry)?.let { depthReadings.addLast(now to it) }
                }
            }
            depthReadings.removeAll { now - it.first > (STABILITY_SECONDS * 1000).toLong() + 1_000 }
            if (depthSource != null && guidance.isAligned) {
                val recent = depthReadings.filter { now - it.first <= 1_500 }
                if (recent.size >= 3) {
                    depthWaitSince = 0L
                    if (recent.count { it.second.passes } * 2 < recent.size) guidance = FaceGuidance.FLAT_IMAGE
                } else {
                    if (depthWaitSince == 0L) depthWaitSince = now
                    if (now - depthWaitSince > FaceDepthMath.MISSING_AFTER_MS) guidance = FaceGuidance.DEPTH_MISSING
                }
            } else depthWaitSince = 0L
            if (!guidance.isAligned || face == null) {
                // A short slip keeps the hold; a longer one starts over.
                // The time out of position never counts towards the hold.
                lastAligned = 0L
                if (lastAlignedEnd != 0L && now - lastAlignedEnd > TOLERATED_GAP_MS) startHoldOver()
                onProgress(CaptureProgress(fraction = (alignedMillis / (STABILITY_SECONDS * 1000f)).coerceIn(0f, 1f), guidance = guidance,
                    lowLight = lowLight, blankFeed = blank))
                return null
            }
            // Aligned again, but after too long a slip: the hold starts over here (iOS checks every frame).
            if (lastAlignedEnd != 0L && now - lastAlignedEnd > TOLERATED_GAP_MS) startHoldOver()
            aligned = true
            if (lastAligned != 0L) alignedMillis += now - lastAligned
            lastAligned = now
            samples.removeAll { now - it.first > SAMPLE_WINDOW_MS }
            if (samples.lastOrNull()?.let { now - it.first >= SAMPLE_SPACING_MS } != false) {
                samples.addLast(now to pipeline.alignedCrop(bitmap, face))
                while (samples.size > pipeline.frameCount) samples.removeFirst()
                if (portrait == null) portrait = crop(bitmap, face.box)
            }
            val held = alignedMillis / 1000f
            onProgress(CaptureProgress(
                fraction = (held / STABILITY_SECONDS).coerceIn(0f, 1f),
                guidance = guidance,
                secondsRemaining = max(0, ceil(STABILITY_SECONDS - held).toInt()),
                lowLight = lowLight,
            ))
            if (held >= STABILITY_SECONDS && samples.size == pipeline.frameCount) {
                // The hold as a whole must pass the depth check, as on iOS; otherwise it starts over.
                var depthSummary: FaceDepthSummary? = null
                if (depthSource != null) {
                    val during = depthReadings.filter { now - it.first <= (STABILITY_SECONDS * 1000).toLong() + 100 }.map { it.second }
                    if (!FaceDepthMath.capturePasses(during)) {
                        startHoldOver()
                        onProgress(CaptureProgress(guidance = if (during.size < FaceDepthMath.MINIMUM_READINGS)
                            FaceGuidance.DEPTH_MISSING else FaceGuidance.FLAT_IMAGE, lowLight = lowLight))
                        return null
                    }
                    depthSummary = FaceDepthMath.summary(during)
                }
                val crops = samples.map { it.second }
                val taken = portrait
                portrait = null
                reset()
                embedding.set(true)
                return CompletedHold(crops, taken, token, System.currentTimeMillis(), depthSummary)
            }
            return null
        } catch (error: Throwable) {
            reset()
            onError(FaceAnalysisException(error))
            return null
        } finally {
            lastEnd = SystemClock.elapsedRealtime()
            // Not after a capture, which started over.
            if (aligned && lastAligned != 0L) lastAlignedEnd = lastEnd
        }
    }

    /** One depth reading of [face], found in the analysis [bitmap], on the depth camera's [frame]. */
    private fun measureDepth(frame: DepthFrame, face: DetectedFace, bitmap: Bitmap, geometry: FrameGeometry): FaceDepthSample? {
        if (face.landmarks.size < 5) return null
        fun map(x: Float, y: Float) = FaceDepthMath.toDepth(x / bitmap.width, y / bitmap.height, geometry)
        val a = map(face.box.left, face.box.top)
        val b = map(face.box.right, face.box.bottom)
        val box = floatArrayOf(minOf(a.first, b.first), minOf(a.second, b.second), maxOf(a.first, b.first), maxOf(a.second, b.second))
        val points = FloatArray(10)
        face.landmarks.take(5).forEachIndexed { index, point ->
            val (x, y) = map(point.x, point.y)
            points[index * 2] = x
            points[index * 2 + 1] = y
        }
        return runCatching { FaceDepthMath.measure(frame, box, points) }.getOrNull()
    }

    /** Average luminance in 0…1 over a sparse grid; cheap enough for every analysed frame. */
    private fun meanLuminance(bitmap: Bitmap): Float {
        val step = max(1, min(bitmap.width, bitmap.height) / 24)
        var total = 0f
        var count = 0
        var y = step / 2
        while (y < bitmap.height) {
            var x = step / 2
            while (x < bitmap.width) {
                val pixel = bitmap.getPixel(x, y)
                total += 0.2126f * ((pixel shr 16) and 255) + 0.7152f * ((pixel shr 8) and 255) + 0.0722f * (pixel and 255)
                count++
                x += step
            }
            y += step
        }
        return if (count == 0) 0f else total / count / 255f
    }

    /** Square crop around the face, 1.9× its size, scaled to 384 px. */
    private fun crop(bitmap: Bitmap, box: RectF): Bitmap? = runCatching {
        val side = min(max(box.width(), box.height()) * 1.9f, min(bitmap.width, bitmap.height).toFloat())
        val left = (box.centerX() - side / 2f).coerceIn(0f, bitmap.width - side)
        val top = (box.centerY() - side / 2f - side * 0.04f).coerceIn(0f, bitmap.height - side)
        val square = Bitmap.createBitmap(bitmap, left.roundToInt(), top.roundToInt(), side.roundToInt(), side.roundToInt())
        Bitmap.createScaledBitmap(square, 384, 384, true).also { if (it !== square) square.recycle() }
    }.getOrNull()

    private fun overlap(a: RectF, b: RectF): Float {
        val intersection = max(0f, min(a.right, b.right) - max(a.left, b.left)) *
            max(0f, min(a.bottom, b.bottom) - max(a.top, b.top))
        return intersection / (a.width() * a.height() + b.width() * b.height() - intersection)
    }

    companion object {
        const val STABILITY_SECONDS = 2f
        const val SAMPLE_SPACING_MS = 400L
        const val SAMPLE_WINDOW_MS = 1_500L
        const val TOLERATED_GAP_MS = 600L
        /** A depth frame older than this does not describe the colour frame being analysed. */
        private const val DEPTH_FRAME_AGE_MS = 300L
        /** Mean luminance below which a lit face is likely too dark for reliable recognition. */
        private const val LOW_LIGHT = 0.16f
    }
}
