package it.tesifhe.varco.model

import java.io.File
import kotlin.math.abs

/** Expected RGB and landmark arguments are extracted from the independent synthetic OpenCV fixture. */
object AlignmentFixtureCheck {
    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.size == 5) { "width height source-landmarks-csv target-landmarks-csv expected-rgb-file" }
        val width = arguments[0].toInt()
        val height = arguments[1].toInt()
        val source = arguments[2].split(',').map { it.toFloat() }.toFloatArray()
        val target = arguments[3].split(',').map { it.toFloat() }.toFloatArray()
        val pixels = IntArray(width * height) { index ->
            val x = index % width
            val y = index / width
            (255 shl 24) or (((3 * x + 5 * y) % 256) shl 16) or
                (((7 * x + 11 * y) % 256) shl 8) or ((13 * x + 17 * y) % 256)
        }
        val actual = ArcFaceAlignmentKernel.crop(pixels, width, height, source, target)
        val expected = File(arguments[4]).readBytes()
        require(actual.size == expected.size)
        val differences = actual.indices.count { actual[it] != expected[it] }
        val maximumDifference = actual.indices.maxOf { abs((actual[it].toInt() and 255) - (expected[it].toInt() and 255)) }
        println("crop_bytes=${actual.size} mismatched_bytes=$differences maximum_difference=$maximumDifference")
        check(differences == 0) { "Production alignment differs from OpenCV reference" }
    }
}
