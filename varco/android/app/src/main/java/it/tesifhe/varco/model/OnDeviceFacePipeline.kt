package it.tesifhe.varco.model

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.graphics.Bitmap
import android.graphics.PointF
import android.graphics.RectF
import org.json.JSONObject
import java.io.File
import java.nio.FloatBuffer
import java.security.MessageDigest
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

data class DetectedFace(val box: RectF, val score: Float, val landmarks: List<PointF>)

/** CPU ONNX sessions. The exact existing detector and recognizer are identified by SHA256. */
class OnDeviceFacePipeline private constructor(
    private val environment: OrtEnvironment,
    private val detector: OrtSession,
    private val recognizer: OrtSession,
    private val manifest: JSONObject,
) : AutoCloseable {
    val frameCount = manifest.getInt("frame_count")
    private val detectorSpec = manifest.getJSONObject("detector")
    private val recognitionSpec = manifest.getJSONObject("recognition")
    private val target = manifest.getJSONObject("alignment").getJSONArray("target_landmarks").let { points ->
        List(5) { index ->
            points.getJSONArray(index).let { PointF(it.getDouble(0).toFloat(), it.getDouble(1).toFloat()) }
        }
    }

    fun detect(bitmap: Bitmap): DetectedFace? = detectFaces(bitmap).maxByOrNull { it.box.width() * it.box.height() }

    /** Every face found, after overlap suppression. */
    @Synchronized
    fun detectFaces(bitmap: Bitmap): List<DetectedFace> {
        val side = 160
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val raster = DetectorPreprocessing.prepare(pixels, bitmap.width, bitmap.height)
        val scale = raster.coordinateScale.toFloat()
        val plane = side * side
        val input = FloatArray(3 * plane)
        for (index in 0 until plane) {
            input[index] = ((raster.rgb[index * 3].toInt() and 255) - 127.5f) / 128f
            input[plane + index] = ((raster.rgb[index * 3 + 1].toInt() and 255) - 127.5f) / 128f
            input[2 * plane + index] = ((raster.rgb[index * 3 + 2].toInt() and 255) - 127.5f) / 128f
        }
        val faces = mutableListOf<DetectedFace>()
        OnnxTensor.createTensor(environment, FloatBuffer.wrap(input), longArrayOf(1, 3, 160, 160)).use { tensor ->
            detector.run(mapOf(detectorSpec.getString("input_name") to tensor)).use { result ->
                val names = detectorSpec.getJSONArray("output_names")
                for ((level, stride) in listOf(8, 16, 32).withIndex()) {
                    val scores = floats(result, names.getString(level))
                    val boxes = floats(result, names.getString(level + 3))
                    val landmarks = floats(result, names.getString(level + 6))
                    val grid = side / stride
                    val rows = grid * grid * 2
                    require(scores.size == rows && boxes.size == rows * 4 && landmarks.size == rows * 10) {
                        "Il rilevatore ha restituito una forma non compatibile."
                    }
                    for (index in scores.indices) {
                        val score = scores[index]
                        if (!score.isFinite() || score < 0.5f) continue
                        val location = index / 2
                        val centerX = (location % grid * stride).toFloat()
                        val centerY = (location / grid * stride).toFloat()
                        val offset = index * 4
                        val box = RectF(
                            (centerX - boxes[offset] * stride) / scale,
                            (centerY - boxes[offset + 1] * stride) / scale,
                            (centerX + boxes[offset + 2] * stride) / scale,
                            (centerY + boxes[offset + 3] * stride) / scale,
                        )
                        val points = List(5) { landmark ->
                            val start = index * 10 + landmark * 2
                            PointF((centerX + landmarks[start] * stride) / scale,
                                (centerY + landmarks[start + 1] * stride) / scale)
                        }
                        if (box.width() > 0 && box.height() > 0 &&
                            listOf(box.left, box.top, box.right, box.bottom).all { it.isFinite() } &&
                            points.all { it.x.isFinite() && it.y.isFinite() }) {
                            faces += DetectedFace(box, score, points)
                        }
                    }
                }
            }
        }
        val remaining = faces.sortedByDescending { it.score }.toMutableList()
        val accepted = mutableListOf<DetectedFace>()
        while (remaining.isNotEmpty()) {
            val face = remaining.removeAt(0)
            accepted += face
            remaining.removeAll { inclusiveIoU(face.box, it.box) > 0.4f }
        }
        return accepted
    }

    /** Returns raw float32 model output. Rust owns all normalization and fusion. */
    /** The aligned 112×112 RGB face, cheap: what the recognizer will read, kept for later. */
    fun alignedCrop(bitmap: Bitmap, face: DetectedFace): ByteArray = ArcFaceAlignment.crop(bitmap, face.landmarks, target)

    fun embedding(bitmap: Bitmap, face: DetectedFace): FloatArray = embedding(alignedCrop(bitmap, face))

    @Synchronized
    fun embedding(rgb: ByteArray): FloatArray {
        val plane = 112 * 112
        val input = FloatArray(3 * plane)
        for (index in 0 until plane) {
            input[index] = (rgb[index * 3].toInt().and(255) - 127.5f) / 127.5f
            input[plane + index] = (rgb[index * 3 + 1].toInt().and(255) - 127.5f) / 127.5f
            input[2 * plane + index] = (rgb[index * 3 + 2].toInt().and(255) - 127.5f) / 127.5f
        }
        OnnxTensor.createTensor(environment, FloatBuffer.wrap(input), longArrayOf(1, 3, 112, 112)).use { tensor ->
            recognizer.run(mapOf(recognitionSpec.getString("input_name") to tensor)).use { output ->
                val result = floats(output, recognitionSpec.getJSONArray("output_names").getString(0))
                require(result.size == 512 && result.all { it.isFinite() }) { "Embedding locale non valido." }
                return result
            }
        }
    }

    @Synchronized
    override fun close() { detector.close(); recognizer.close() }

    companion object {
        fun load(context: Context): OnDeviceFacePipeline {
            val manifest = context.assets.open("manifest.json").bufferedReader().use { JSONObject(it.readText()) }
            require(manifest.getInt("schema_version") == 1 && manifest.getInt("embedding_dimension") == 512) {
                "I modelli inclusi in questa build non sono compatibili. Aggiorna Varco."
            }
            val directory = File(context.noBackupFilesDir, "models").apply { mkdirs() }
            val detector = stageModel(context, directory, manifest.getJSONObject("detector"))
            val recognition = stageModel(context, directory, manifest.getJSONObject("recognition"))
            val environment = OrtEnvironment.getEnvironment()
            val options = OrtSession.SessionOptions().apply {
                setIntraOpNumThreads(2)
                setInterOpNumThreads(1)
                setOptimizationLevel(OrtSession.SessionOptions.OptLevel.BASIC_OPT)
            }
            return options.use {
                val detectorSession = environment.createSession(detector.absolutePath, it)
                try {
                    OnDeviceFacePipeline(environment, detectorSession,
                        environment.createSession(recognition.absolutePath, it), manifest)
                } catch (error: Throwable) {
                    detectorSession.close()
                    throw error
                }
            }
        }

        private fun stageModel(context: Context, directory: File, spec: JSONObject): File {
            val asset = spec.getString("filename")
            require(asset.startsWith("assets/") && !asset.contains("..")) { "I modelli inclusi in questa build non sono validi. Aggiorna Varco." }
            val target = File(directory, asset.substringAfterLast('/'))
            val expected = spec.getString("sha256")
            if (target.isFile && target.length() == spec.getLong("bytes") && sha256(target) == expected) return target
            val temporary = File(directory, "${target.name}.partial")
            try {
                context.assets.open(asset).use { input -> temporary.outputStream().use { input.copyTo(it, 1024 * 1024) } }
                require(temporary.length() == spec.getLong("bytes") && sha256(temporary) == expected) {
                    "I modelli locali non corrispondono alla versione prevista."
                }
                check(temporary.renameTo(target)) { "Impossibile preparare i modelli locali." }
            } finally { temporary.delete() }
            return target
        }

        private fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(1024 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    digest.update(buffer, 0, count)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        private fun floats(result: OrtSession.Result, name: String): FloatArray {
            val value = result.get(name).orElseThrow { IllegalStateException("Output modello mancante.") }
            require(value is OnnxTensor) { "Tipo di output modello non compatibile." }
            val buffer = value.floatBuffer
            return FloatArray(buffer.remaining()).also { buffer.get(it) }
        }

        private fun inclusiveIoU(a: RectF, b: RectF): Float {
            val intersection = max(0f, min(a.right, b.right) - max(a.left, b.left) + 1f) *
                max(0f, min(a.bottom, b.bottom) - max(a.top, b.top) + 1f)
            val areaA = (a.width() + 1f) * (a.height() + 1f)
            val areaB = (b.width() + 1f) * (b.height() + 1f)
            return intersection / (areaA + areaB - intersection)
        }
    }
}

/** Bitmap adapter: all numerical alignment runs in the independently testable production kernel. */
internal object ArcFaceAlignment {
    fun crop(bitmap: Bitmap, source: List<PointF>, target: List<PointF>): ByteArray {
        require(source.size == 5 && target.size == 5)
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        val sourceCoordinates = FloatArray(10) { index ->
            if (index % 2 == 0) source[index / 2].x else source[index / 2].y
        }
        val targetCoordinates = FloatArray(10) { index ->
            if (index % 2 == 0) target[index / 2].x else target[index / 2].y
        }
        return ArcFaceAlignmentKernel.crop(pixels, bitmap.width, bitmap.height, sourceCoordinates, targetCoordinates)
    }
}
