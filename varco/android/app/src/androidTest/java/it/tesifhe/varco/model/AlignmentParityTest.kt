package it.tesifhe.varco.model

import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.PointF
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Independent OpenCV fixture on a synthetic RGB coordinate image, never a real photograph. */
@RunWith(AndroidJUnit4::class)
class AlignmentParityTest {
    @Test
    fun detectorResizeMatchesBothIndependentReferenceCases() {
        val context = InstrumentationRegistry.getInstrumentation().context
        val fixtures = context.assets.open("detector-resize-fixtures.json").bufferedReader()
            .use { JSONObject(it.readText()).getJSONArray("cases") }
        for (index in 0 until fixtures.length()) {
            val fixture = fixtures.getJSONObject(index)
            val source = fixture.getJSONObject("source_image")
            val width = source.getInt("width")
            val height = source.getInt("height")
            val pixels = pattern(width, height)
            val actual = DetectorPreprocessing.prepare(pixels, width, height)
            assertEquals(fixture.getInt("expected_resized_width"), actual.resizedWidth)
            assertEquals(fixture.getInt("expected_resized_height"), actual.resizedHeight)
            assertEquals(fixture.getDouble("expected_coordinate_scale"), actual.coordinateScale, 1e-14)
            val expected = Base64.decode(fixture.getJSONObject("expected_detector_image").getString("rgb_bytes_base64"), Base64.DEFAULT)
            assertArrayEquals(fixture.getString("name"), expected, actual.rgb)
        }
    }

    @Test
    fun similarityCropMatchesReferenceBytes() {
        val context = InstrumentationRegistry.getInstrumentation().context
        val fixture = context.assets.open("alignment-fixture.json").bufferedReader().use { JSONObject(it.readText()) }
        val source = fixture.getJSONObject("source_image")
        val width = source.getInt("width")
        val height = source.getInt("height")
        val pixels = pattern(width, height)
        val image = Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888)
        try {
            val actual = ArcFaceAlignment.crop(image,
                points(fixture.getJSONArray("source_landmarks")), points(fixture.getJSONArray("target_landmarks")))
            val expected = Base64.decode(fixture.getJSONObject("expected_crop").getString("rgb_bytes_base64"), Base64.DEFAULT)
            assertArrayEquals("Native crop differs from the independent OpenCV reference", expected, actual)
        } finally { image.recycle() }
    }

    private fun points(array: JSONArray) = List(array.length()) { index ->
        array.getJSONArray(index).let { PointF(it.getDouble(0).toFloat(), it.getDouble(1).toFloat()) }
    }

    private fun pattern(width: Int, height: Int) = IntArray(width * height) { index ->
        val x = index % width
        val y = index / width
        Color.rgb((3 * x + 5 * y) % 256, (7 * x + 11 * y) % 256, (13 * x + 17 * y) % 256)
    }
}
