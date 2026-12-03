package it.tesifhe.varco.model

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import java.io.ByteArrayInputStream
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Decodes a still picture for the face pipeline, as iOS does in RGBImage(encoded:). A picture whose longer
 * side exceeds [MAXIMUM_SIDE] (a full-resolution photograph, for example) is scaled down to that side,
 * keeping the aspect ratio, instead of being rejected, and a stored EXIF orientation is applied so that the
 * face is upright. Camera frames reach the pipeline as bitmaps and never pass through here.
 */
object StillImage {
    const val MAXIMUM_SIDE = 4096

    fun decode(bytes: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val longer = max(bounds.outWidth, bounds.outHeight)
        if (longer <= 0) return null
        val options = BitmapFactory.Options().apply {
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inSampleSize = 1
            // Power-of-two subsampling while the result stays at least MAXIMUM_SIDE long, then one exact resize.
            while (longer / (inSampleSize * 2) >= MAXIMUM_SIDE) inSampleSize *= 2
        }
        var bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options) ?: return null
        val side = max(bitmap.width, bitmap.height)
        if (side > MAXIMUM_SIDE) {
            val factor = MAXIMUM_SIDE.toDouble() / side
            bitmap = replace(bitmap, Bitmap.createScaledBitmap(bitmap,
                max(1, (bitmap.width * factor).roundToInt()), max(1, (bitmap.height * factor).roundToInt()), true))
        }
        val matrix = orientationMatrix(bytes) ?: return bitmap
        // Quarter turns and mirrors move whole pixels: no filtering, the values stay the same.
        return replace(bitmap, Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, false))
    }

    private fun replace(old: Bitmap, new: Bitmap): Bitmap {
        if (new !== old) old.recycle()
        return new
    }

    /** The transform that makes the stored picture upright, or null when it already is. */
    private fun orientationMatrix(bytes: ByteArray): Matrix? {
        val orientation = runCatching {
            ExifInterface(ByteArrayInputStream(bytes))
                .getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
        }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
        return Matrix().apply {
            when (orientation) {
                ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> setScale(-1f, 1f)
                ExifInterface.ORIENTATION_ROTATE_180 -> setRotate(180f)
                ExifInterface.ORIENTATION_FLIP_VERTICAL -> { setRotate(180f); postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_TRANSPOSE -> { setRotate(90f); postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_ROTATE_90 -> setRotate(90f)
                ExifInterface.ORIENTATION_TRANSVERSE -> { setRotate(-90f); postScale(-1f, 1f) }
                ExifInterface.ORIENTATION_ROTATE_270 -> setRotate(-90f)
                else -> return null
            }
        }
    }
}
