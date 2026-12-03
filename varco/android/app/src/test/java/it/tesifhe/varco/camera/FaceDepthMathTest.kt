package it.tesifhe.varco.camera

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.exp
import kotlin.math.roundToInt

/** The depth check on synthetic DEPTH16 maps: a face passes, a print or a bent sheet does not. */
class FaceDepthMathTest {
    private val width = 160
    private val height = 120
    private val box = floatArrayOf(0.30f, 0.20f, 0.70f, 0.80f)
    // Left eye, right eye, nose, left and right mouth corners.
    private val landmarks = floatArrayOf(0.42f, 0.40f, 0.58f, 0.40f, 0.50f, 0.52f, 0.44f, 0.65f, 0.56f, 0.65f)

    private fun frame(valid: (Int, Int) -> Boolean = { _, _ -> true }, depth: (Double, Double) -> Double): DepthFrame {
        val samples = ShortArray(width * height) { index ->
            val x = index % width
            val y = index / width
            if (!valid(x, y)) 0 else {
                val millimetres = (depth((x + 0.5) / width, (y + 0.5) / height) * 1000).roundToInt()
                // Confidence bits 0: full confidence.
                (millimetres and 0x1FFF).toShort()
            }
        }
        return DepthFrame(width, height, samples, 0L)
    }

    private fun bump(u: Double, v: Double, cu: Double, cv: Double, sigma: Double) =
        exp(-((u - cu) * (u - cu) + (v - cv) * (v - cv)) / (2 * sigma * sigma))

    /** A rounded face 40 cm away: a dome, a nose 2 cm forward, eye sockets a little back. */
    private fun face(u: Double, v: Double): Double {
        var z = 0.40 + 0.5 * ((u - 0.5) * (u - 0.5) + (v - 0.5) * (v - 0.5))
        z -= 0.020 * bump(u, v, 0.50, 0.52, 0.03)
        z += 0.006 * bump(u, v, 0.42, 0.40, 0.02) + 0.006 * bump(u, v, 0.58, 0.40, 0.02)
        return z
    }

    @Test
    fun aFacePasses() {
        val sample = FaceDepthMath.measure(frame(depth = ::face), box, landmarks)
        assertNotNull(sample)
        assertTrue("relief ${sample!!.relief}", sample.relief >= FaceDepthMath.MINIMUM_RELIEF)
        assertTrue("nose ${sample.noseBump}", sample.noseBump >= FaceDepthMath.MINIMUM_NOSE_BUMP)
        assertTrue(sample.passes)
    }

    @Test
    fun aNoisyFaceStillPasses() {
        // About 1 mm of deterministic noise, the order of a depth sensor's at arm's length.
        val sample = FaceDepthMath.measure(frame { u, v -> face(u, v) + 0.001 * kotlin.math.sin(u * 997 + v * 1543) }, box, landmarks)
        assertTrue(sample!!.passes)
    }

    @Test
    fun aTiltedPrintFails() {
        val sample = FaceDepthMath.measure(frame { u, v -> 0.40 + 0.08 * (u - 0.5) + 0.03 * (v - 0.5) }, box, landmarks)
        assertNotNull(sample)
        assertTrue("relief ${sample!!.relief}", sample.relief < FaceDepthMath.MINIMUM_RELIEF)
        assertFalse(sample.passes)
    }

    @Test
    fun aSheetBentAroundACylinderFails() {
        // Curved by about 2.4 cm across the face: enough relief, but no nose once the curve is removed.
        val sample = FaceDepthMath.measure(frame { u, _ -> 0.40 + 0.6 * (u - 0.5) * (u - 0.5) }, box, landmarks)
        assertNotNull(sample)
        assertTrue("relief ${sample!!.relief}", sample.relief >= FaceDepthMath.MINIMUM_RELIEF)
        assertTrue("nose ${sample.noseBump}", sample.noseBump < FaceDepthMath.MINIMUM_NOSE_BUMP)
        assertFalse(sample.passes)
    }

    @Test
    fun tooFewReadingsGiveNoSample() {
        // Only one row and one column in five readable, as with sunlight or a glossy screen: about 36% coverage.
        val sample = FaceDepthMath.measure(frame(valid = { x, y -> (x % 5 == 0) || (y % 5 == 0) }, depth = ::face), box, landmarks)
        assertNull(sample)
    }

    @Test
    fun aCaptureNeedsEnoughPassingReadings() {
        val good = FaceDepthSample(0.02, 0.01, 1.0)
        val bad = FaceDepthSample(0.002, 0.0, 1.0)
        assertFalse(FaceDepthMath.capturePasses(List(4) { good }))
        assertTrue(FaceDepthMath.capturePasses(List(8) { good } + List(2) { bad }))
        assertFalse(FaceDepthMath.capturePasses(List(7) { good } + List(3) { bad }))
    }

    @Test
    fun theCropMapsBackToTheSensor() {
        // Sensor crop (0.2, 0, 0.8, 1) of a front camera rotated by 270° to be upright.
        val geometry = FaceDepthMath.uprightGeometry(0.2f, 0f, 0.8f, 1f, 270)
        val topLeft = FaceDepthMath.toDepth(0f, 0f, geometry)
        val bottomRight = FaceDepthMath.toDepth(1f, 1f, geometry)
        val xs = listOf(topLeft.first, bottomRight.first).sorted()
        val ys = listOf(topLeft.second, bottomRight.second).sorted()
        assertEquals(0.2f, xs[0], 1e-6f)
        assertEquals(0.8f, xs[1], 1e-6f)
        assertEquals(0f, ys[0], 1e-6f)
        assertEquals(1f, ys[1], 1e-6f)
        for (rotation in listOf(0, 90, 180, 270)) {
            val whole = FaceDepthMath.uprightGeometry(0f, 0f, 1f, 1f, rotation)
            val centre = FaceDepthMath.toDepth(0.5f, 0.5f, whole)
            assertEquals(0.5f, centre.first, 1e-6f)
            assertEquals(0.5f, centre.second, 1e-6f)
        }
    }
}
