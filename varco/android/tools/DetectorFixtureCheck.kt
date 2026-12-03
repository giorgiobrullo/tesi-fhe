package it.tesifhe.varco.model

import java.io.File
import kotlin.math.abs

/** Host harness for the exact production kernel; expected bytes come from independent OpenCV fixtures. */
fun main(arguments: Array<String>) {
    require(arguments.size == 3) { "width height expected-rgb-file" }
    val width = arguments[0].toInt()
    val height = arguments[1].toInt()
    val pixels = IntArray(width * height) { index ->
        val x = index % width
        val y = index / width
        (255 shl 24) or (((3 * x + 5 * y) % 256) shl 16) or
            (((7 * x + 11 * y) % 256) shl 8) or ((13 * x + 17 * y) % 256)
    }
    val actual = DetectorPreprocessing.prepare(pixels, width, height)
    val expected = File(arguments[2]).readBytes()
    require(actual.rgb.size == expected.size)
    val differences = actual.rgb.indices.count { actual.rgb[it] != expected[it] }
    val maximumDifference = actual.rgb.indices.maxOf { abs((actual.rgb[it].toInt() and 255) - (expected[it].toInt() and 255)) }
    println("resize=${actual.resizedWidth}x${actual.resizedHeight} scale=${actual.coordinateScale} mismatched_bytes=$differences maximum_difference=$maximumDifference")
    check(differences == 0) { "Production detector resize differs from OpenCV reference" }
}
