package it.tesifhe.varco.model

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.varco_client.protocolInfoJson
import uniffi.varco_client.quantizeEmbeddings
import java.io.File
import java.security.MessageDigest

/**
 * Runs the app's own chain (StillImage decoding, detection, alignment, recognition, Rust fusion and
 * quantization) on still pictures listed in parity/job.json of the app's private files directory, the
 * same picture standing for the three frames of a capture, and writes one JSON line per picture.
 * Skipped unless that job file exists; the pictures are pushed by the evaluation script, never bundled.
 */
@RunWith(AndroidJUnit4::class)
class StillImageParityTest {
    @Test
    fun runParityJob() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val directory = File(context.filesDir, "parity")
        val job = File(directory, "job.json")
        assumeTrue("no parity job", job.isFile)
        val items = JSONObject(job.readText()).getJSONArray("items")
        val protocol = JSONObject(protocolInfoJson())
        val scale = listOf("scale", "scala", "quantization_scale").first { protocol.has(it) }.let { protocol.getDouble(it) }
        val output = File(directory, "results.jsonl")
        val done = if (output.isFile) output.readLines().filter { it.isNotBlank() }.map { JSONObject(it).getString("id") }.toSet() else emptySet()
        OnDeviceFacePipeline.load(context).use { pipeline ->
            for (index in 0 until items.length()) {
                val item = items.getJSONObject(index)
                val id = item.getString("id")
                if (id in done) continue
                val bytes = File(directory, item.getString("file")).readBytes()
                val record = JSONObject().put("id", id)
                    .put("sha256", MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
                val started = System.nanoTime()
                val bitmap = StillImage.decode(bytes)
                if (bitmap == null) {
                    record.put("engine_status", "undecodable")
                } else {
                    record.put("width", bitmap.width).put("height", bitmap.height)
                    val face = pipeline.detect(bitmap)
                    if (face == null) {
                        record.put("engine_status", "noFace")
                    } else {
                        val embedding = pipeline.embedding(bitmap, face)
                        val frames = FloatArray(3 * 512).also { for (f in 0 until 3) embedding.copyInto(it, f * 512) }
                        val vector = quantizeEmbeddings(frames.toList(), 3u, scale)
                        record.put("engine_status", "ok").put("vector", JSONArray(vector.map { it.toLong() }))
                    }
                    bitmap.recycle()
                }
                record.put("millis", (System.nanoTime() - started) / 1_000_000)
                output.appendText(record.toString() + "\n")
            }
        }
    }
}
