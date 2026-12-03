package it.tesifhe.varco.model

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.media.ExifInterface
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File

/** StillImage.decode on synthetic pictures: size limit and EXIF orientation. */
@RunWith(AndroidJUnit4::class)
class StillImageTest {
    /** Left half red, right half blue. */
    private fun picture(width: Int, height: Int): Bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).also {
        val canvas = Canvas(it)
        canvas.drawRect(0f, 0f, width / 2f, height.toFloat(), Paint().apply { color = Color.RED })
        canvas.drawRect(width / 2f, 0f, width.toFloat(), height.toFloat(), Paint().apply { color = Color.BLUE })
    }

    private fun encode(bitmap: Bitmap, format: Bitmap.CompressFormat = Bitmap.CompressFormat.PNG): ByteArray =
        ByteArrayOutputStream().also { bitmap.compress(format, 95, it) }.toByteArray()

    private fun red(pixel: Int) = Color.red(pixel) > 200 && Color.blue(pixel) < 60
    private fun blue(pixel: Int) = Color.blue(pixel) > 200 && Color.red(pixel) < 60

    @Test
    fun pictureWithinLimitKeepsItsSize() {
        val image = StillImage.decode(encode(picture(640, 480)))!!
        assertEquals(listOf(640, 480), listOf(image.width, image.height))
    }

    @Test
    fun largerPictureIsScaledToTheLimit() {
        for ((width, height) in listOf(6000 to 300, 9000 to 300)) {   // the second also uses power-of-two subsampling
            val image = StillImage.decode(encode(picture(width, height)))!!
            assertEquals(StillImage.MAXIMUM_SIDE, image.width)
            assertEquals(300.0 * StillImage.MAXIMUM_SIDE / width, image.height.toDouble(), 1.0)
            assertTrue(red(image.getPixel(10, image.height / 2)))
            assertTrue(blue(image.getPixel(image.width - 10, image.height / 2)))
        }
    }

    @Test
    fun exifOrientationIsApplied() {
        // Orientation 6: the stored picture must be turned 90 degrees clockwise, so its left half goes on top.
        val file = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "orientation.jpg")
        file.writeBytes(encode(picture(400, 200), Bitmap.CompressFormat.JPEG))
        ExifInterface(file.path).apply {
            setAttribute(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_ROTATE_90.toString())
            saveAttributes()
        }
        val image = StillImage.decode(file.readBytes())!!
        file.delete()
        assertEquals(listOf(200, 400), listOf(image.width, image.height))
        assertTrue(red(image.getPixel(100, 50)))
        assertTrue(blue(image.getPixel(100, 350)))
    }
}
