package it.tesifhe.varco.model

import kotlin.math.floor
import kotlin.math.max

internal data class DetectorRaster(
    val rgb: ByteArray,
    val resizedWidth: Int,
    val resizedHeight: Int,
    val coordinateScale: Double,
)

/**
 * SCRFD's uint8 OpenCV INTER_LINEAR preprocessing, isolated from Android bitmap APIs.
 * The fixed-point horizontal/vertical path deliberately preserves OpenCV's intermediate
 * shifts. A single continuous bilinear expression differs on noninteger resize factors.
 */
internal object DetectorPreprocessing {
    private const val SIDE = 160
    private const val COEFFICIENT_SCALE = 2048f

    fun prepare(argb: IntArray, width: Int, height: Int): DetectorRaster {
        require(width > 0 && height > 0 && width.toLong() * height == argb.size.toLong())
        val aspect = height.toDouble() / width
        val resizedWidth: Int
        val resizedHeight: Int
        if (aspect > 1.0) {
            resizedHeight = SIDE
            resizedWidth = max(1, (SIDE / aspect).toInt())
        } else {
            resizedWidth = SIDE
            resizedHeight = max(1, (SIDE * aspect).toInt())
        }
        val result = ByteArray(SIDE * SIDE * 3)
        val halfArea = width == resizedWidth * 2 && height == resizedHeight * 2
        val horizontalCoefficients = Array(resizedWidth) { coefficients(it, width, resizedWidth, clipFraction = true) }
        for (y in 0 until resizedHeight) {
            val vertical = coefficients(y, height, resizedHeight, clipFraction = false)
            val y0 = vertical.base.coerceIn(0, height - 1)
            val y1 = (vertical.base + 1).coerceIn(0, height - 1)
            for (x in 0 until resizedWidth) {
                val horizontal = horizontalCoefficients[x]
                val x0 = horizontal.base.coerceIn(0, width - 1)
                val x1 = (horizontal.base + 1).coerceIn(0, width - 1)
                for (channel in 0..2) {
                    val shift = 16 - channel * 8
                    fun pixel(px: Int, py: Int): Int = (argb[py * width + px] ushr shift) and 255
                    val value = if (halfArea) {
                        // OpenCV switches exact 2x linear downsampling to its integer area path.
                        (pixel(x * 2, y * 2) + pixel(x * 2 + 1, y * 2) +
                            pixel(x * 2, y * 2 + 1) + pixel(x * 2 + 1, y * 2 + 1) + 2) shr 2
                    } else {
                        val h0 = pixel(x0, y0) * horizontal.first + pixel(x1, y0) * horizontal.second
                        val h1 = pixel(x0, y1) * horizontal.first + pixel(x1, y1) * horizontal.second
                        // OpenCV's specialized uint8 VResizeLinear path truncates each term separately.
                        (((vertical.first * (h0 shr 4)) shr 16) +
                            ((vertical.second * (h1 shr 4)) shr 16) + 2) shr 2
                    }
                    result[(y * SIDE + x) * 3 + channel] = value.coerceIn(0, 255).toByte()
                }
            }
        }
        return DetectorRaster(result, resizedWidth, resizedHeight, resizedHeight.toDouble() / height)
    }

    private data class Coefficients(val base: Int, val first: Int, val second: Int)

    private fun coefficients(destination: Int, sourceSize: Int, destinationSize: Int, clipFraction: Boolean): Coefficients {
        // The reference casts the geometric coordinate to float32 before splitting it.
        val position = ((destination + .5) * sourceSize.toDouble() / destinationSize - .5).toFloat()
        var base = floor(position.toDouble()).toInt()
        var fraction = position - base.toFloat()
        if (clipFraction && (base < 0 || base >= sourceSize - 1)) {
            base = base.coerceIn(0, sourceSize - 1)
            fraction = 0f
        }
        return Coefficients(base,
            Math.rint(((1f - fraction) * COEFFICIENT_SCALE).toDouble()).toInt(),
            Math.rint((fraction * COEFFICIENT_SCALE).toDouble()).toInt())
    }
}
