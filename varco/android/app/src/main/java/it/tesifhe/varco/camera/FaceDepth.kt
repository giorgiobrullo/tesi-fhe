package it.tesifhe.varco.camera

import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Presentation attack check on a front depth camera, the Android counterpart of the iOS TrueDepth
 * check (`FaceDepth` in CameraController.swift). It is a deterrent on the phone, not part of the
 * security model: the server only sees an encrypted request, and a modified client can skip it.
 *
 * Best effort. Android gives apps no portable front depth: ARCore depth is back-camera only, and
 * Camera2 exposes `DEPTH16` only where the manufacturer chose to (documented for the Pixel 4).
 * Where no separate front depth camera can be opened, the check does not exist and the outcome says
 * so. It has not been run on a phone with front depth; the geometry below is tested on synthetic maps.
 *
 * Two criteria, as on iOS. The relief: the face must stand out from the plane that best fits it by
 * at least [MINIMUM_RELIEF] (10th to 90th percentile of the residuals), which a print or a screen does
 * not. The shape: iOS correlates the depth with the ARKit face mesh; Android has no measured mesh, so
 * after removing the overall curve with a quadric (which absorbs a sheet bent around a cylinder or
 * cone) the nose must still be closer than the eyes and mouth corners by [MINIMUM_NOSE_BUMP].
 */
class DepthFrame(val width: Int, val height: Int, private val samples: ShortArray, val timestampMillis: Long) {
    /** Metres, or NaN where `DEPTH16` reports no range or zero confidence. */
    fun metres(x: Int, y: Int): Double {
        if (x !in 0 until width || y !in 0 until height) return Double.NaN
        val sample = samples[y * width + x].toInt() and 0xFFFF
        val range = sample and 0x1FFF
        // DEPTH16: the top three bits are the confidence, 1 meaning 0% (0 means 100%).
        val confidence = (sample shr 13) and 0x7
        if (range == 0 || confidence == 1) return Double.NaN
        return range / 1000.0
    }
}

/** A depth reading of the face, in the depth image's normalized coordinates. */
data class FaceDepthSample(val relief: Double, val noseBump: Double, val coverage: Double) {
    val passes get() = relief >= FaceDepthMath.MINIMUM_RELIEF && noseBump >= FaceDepthMath.MINIMUM_NOSE_BUMP
}

/** What the depth check saw during one capture, for the outcome details. */
data class FaceDepthSummary(val relief: Double, val noseBump: Double, val samples: Int, val passed: Int)

/** Where the depth comes from; [active] turns false if the depth camera could not be opened. */
interface DepthSource {
    val active: Boolean
    fun latest(): DepthFrame?
}

object FaceDepthMath {
    const val MINIMUM_RELIEF = 0.010
    /** Chosen, not calibrated: a nose stands out by about two centimetres, the sensor noise is millimetres. */
    const val MINIMUM_NOSE_BUMP = 0.004
    const val MINIMUM_COVERAGE = 0.6
    /** Share of the readings during a capture that must pass, as on iOS. */
    const val PASSING_SHARE = 0.8
    const val MINIMUM_READINGS = 5
    /** Without a reading for this long the capture waits instead of skipping the check. */
    const val MISSING_AFTER_MS = 1_000L
    private const val GRID = 24

    /**
     * One reading, or null when too little of the face has a valid depth. [box] is left, top, right,
     * bottom and [landmarks] the five detector points (eyes, nose, mouth corners) as x, y pairs, all
     * normalized to the depth image.
     */
    fun measure(frame: DepthFrame, box: FloatArray, landmarks: FloatArray): FaceDepthSample? {
        require(box.size == 4 && landmarks.size == 10)
        // The central 80% of the box: its edges reach hair and the background.
        val inset = 0.1f
        val left = box[0] + (box[2] - box[0]) * inset
        val right = box[2] - (box[2] - box[0]) * inset
        val top = box[1] + (box[3] - box[1]) * inset
        val bottom = box[3] - (box[3] - box[1]) * inset
        val xs = ArrayList<Double>(); val ys = ArrayList<Double>(); val zs = ArrayList<Double>()
        var projected = 0
        for (row in 0 until GRID) for (column in 0 until GRID) {
            val u = left + (right - left) * (column + 0.5f) / GRID
            val v = top + (bottom - top) * (row + 0.5f) / GRID
            val x = (u * frame.width).toInt(); val y = (v * frame.height).toInt()
            if (x !in 0 until frame.width || y !in 0 until frame.height) continue
            projected++
            val z = frame.metres(x, y)
            if (!z.isFinite() || z < 0.1 || z > 1.5) continue
            xs += u - 0.5; ys += v - 0.5; zs += z
        }
        if (projected < 40) return null
        val coverage = zs.size.toDouble() / projected
        if (coverage < MINIMUM_COVERAGE) return null
        // Readings far from the face's median depth are background seen through the box.
        val median = zs.sorted()[zs.size / 2]
        val keep = zs.indices.filter { abs(zs[it] - median) <= 0.06 }
        if (keep.size < 40) return null
        val x = keep.map { xs[it] }; val y = keep.map { ys[it] }; val z = keep.map { zs[it] }

        // A tilted print is still a plane.
        val planeFit = fit(z, x.indices.map { doubleArrayOf(1.0, x[it], y[it]) }) ?: return null
        val flat = z.indices.map { z[it] - planeFit.at(doubleArrayOf(1.0, x[it], y[it])) }.sorted()
        val relief = flat[flat.size * 9 / 10] - flat[flat.size / 10]

        // A bent sheet is fitted by a quadric; a face keeps its nose in front of eyes and mouth.
        fun quadric(u: Double, v: Double) = doubleArrayOf(1.0, u, v, u * u, u * v, v * v)
        val curveFit = fit(z, x.indices.map { quadric(x[it], y[it]) }) ?: return null
        fun residualNear(index: Int): Double? {
            val cu = landmarks[index * 2]; val cv = landmarks[index * 2 + 1]
            val cx = (cu * frame.width).roundToInt(); val cy = (cv * frame.height).roundToInt()
            val values = ArrayList<Double>()
            for (dy in -2..2) for (dx in -2..2) {
                val px = cx + dx; val py = cy + dy
                val depth = frame.metres(px, py)
                if (!depth.isFinite() || abs(depth - median) > 0.06) continue
                val u = (px + 0.5) / frame.width - 0.5; val v = (py + 0.5) / frame.height - 0.5
                values += depth - curveFit.at(quadric(u, v))
            }
            return if (values.size >= 5) values.sorted()[values.size / 2] else null
        }
        val nose = residualNear(2) ?: return null
        val around = listOf(0, 1, 3, 4).mapNotNull(::residualNear)
        if (around.size < 3) return null
        // Closer means smaller depth: the nose residual sits below its neighbours'.
        val noseBump = around.average() - nose
        return FaceDepthSample(relief, noseBump, coverage)
    }

    /** Median readings of a capture. */
    fun summary(samples: List<FaceDepthSample>): FaceDepthSummary? {
        if (samples.isEmpty()) return null
        fun median(values: List<Double>) = values.sorted()[values.size / 2]
        return FaceDepthSummary(median(samples.map { it.relief }), median(samples.map { it.noseBump }),
            samples.size, samples.count { it.passes })
    }

    /** Whether a capture's readings as a whole pass: enough of them, and most of them passing. */
    fun capturePasses(samples: List<FaceDepthSample>): Boolean =
        samples.size >= MINIMUM_READINGS && samples.count { it.passes } >= PASSING_SHARE * samples.size

    private class Fit(val coefficients: DoubleArray) {
        fun at(row: DoubleArray) = row.indices.sumOf { row[it] * coefficients[it] }
    }

    /** Least squares through the normal equations, Gaussian elimination with partial pivoting. */
    private fun fit(values: List<Double>, basis: List<DoubleArray>): Fit? {
        val columns = basis.firstOrNull()?.size ?: return null
        if (values.size <= columns * 4) return null
        val system = Array(columns) { DoubleArray(columns + 1) }
        for ((row, value) in basis.zip(values)) for (i in 0 until columns) {
            for (j in 0 until columns) system[i][j] += row[i] * row[j]
            system[i][columns] += row[i] * value
        }
        for (pivot in 0 until columns) {
            val best = (pivot until columns).maxBy { abs(system[it][pivot]) }
            if (abs(system[best][pivot]) <= 1e-12) return null
            val swap = system[pivot]; system[pivot] = system[best]; system[best] = swap
            for (row in 0 until columns) if (row != pivot) {
                val factor = system[row][pivot] / system[pivot][pivot]
                for (column in pivot..columns) system[row][column] -= factor * system[pivot][column]
            }
        }
        return Fit(DoubleArray(columns) { system[it][columns] / system[it][it] })
    }

    /** Maps a point of the upright analysis crop to the depth image, normalized ([FrameGeometry]). */
    fun toDepth(x: Float, y: Float, geometry: FrameGeometry): Pair<Float, Float> {
        // Back to the whole upright frame, then to the sensor's own orientation.
        val ux = geometry.cropLeft + x * geometry.cropWidth
        val uy = geometry.cropTop + y * geometry.cropHeight
        return when (((geometry.rotation % 360) + 360) % 360) {
            90 -> uy to 1f - ux
            180 -> 1f - ux to 1f - uy
            270 -> 1f - uy to ux
            else -> ux to uy
        }
    }

    /** The view port's crop, given normalized in sensor coordinates, as a [FrameGeometry] of the upright frame. */
    fun uprightGeometry(left: Float, top: Float, right: Float, bottom: Float, rotation: Int): FrameGeometry {
        val r = ((rotation % 360) + 360) % 360
        // Rotating clockwise by r: sensor (x, y) goes to (1 - y, x) for 90, (1 - x, 1 - y) for 180, (y, 1 - x) for 270.
        val (x0, x1, y0, y1) = when (r) {
            90 -> listOf(1f - bottom, 1f - top, left, right)
            180 -> listOf(1f - right, 1f - left, 1f - bottom, 1f - top)
            270 -> listOf(top, bottom, 1f - right, 1f - left)
            else -> listOf(left, right, top, bottom)
        }
        return FrameGeometry(x0, y0, x1 - x0, y1 - y0, r)
    }
}

/**
 * How the analysis frame relates to the camera's: the crop the view port kept, normalized to the
 * whole upright frame, and the rotation that made the sensor image upright. The depth camera is
 * assumed to share the colour camera's orientation and field of view, which holds only roughly.
 */
data class FrameGeometry(val cropLeft: Float, val cropTop: Float, val cropWidth: Float, val cropHeight: Float, val rotation: Int)
