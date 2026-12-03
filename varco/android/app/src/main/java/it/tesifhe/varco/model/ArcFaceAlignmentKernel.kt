package it.tesifhe.varco.model

/** Production alignment kernel, independent of Android APIs so the exact arithmetic is host-testable. */
internal object ArcFaceAlignmentKernel {
    fun crop(argb: IntArray, width: Int, height: Int, source: FloatArray, target: FloatArray): ByteArray {
        require(width > 0 && height > 0 && width.toLong() * height == argb.size.toLong())
        require(source.size == 10 && target.size == 10 && source.all { it.isFinite() } && target.all { it.isFinite() })
        val sourceX = (0..4).sumOf { source[it * 2].toDouble() } / 5.0
        val sourceY = (0..4).sumOf { source[it * 2 + 1].toDouble() } / 5.0
        val targetX = (0..4).sumOf { target[it * 2].toDouble() } / 5.0
        val targetY = (0..4).sumOf { target[it * 2 + 1].toDouble() } / 5.0
        var denominator = 0.0
        var numeratorA = 0.0
        var numeratorB = 0.0
        for (index in 0..4) {
            val sx = source[index * 2] - sourceX
            val sy = source[index * 2 + 1] - sourceY
            val tx = target[index * 2] - targetX
            val ty = target[index * 2 + 1] - targetY
            denominator += sx * sx + sy * sy
            numeratorA += sx * tx + sy * ty
            numeratorB += sx * ty - sy * tx
        }
        require(denominator > 1e-10) { "Landmark del volto non validi." }
        val a = numeratorA / denominator
        val b = numeratorB / denominator
        val tx = targetX - a * sourceX + b * sourceY
        val ty = targetY - b * sourceX - a * sourceY
        val determinant = a * a + b * b
        require(determinant > 1e-12) { "Allineamento del volto non valido." }
        val m00 = a / determinant
        val m01 = b / determinant
        val m10 = -b / determinant
        val m11 = a / determinant
        val m02 = -(m00 * tx + m01 * ty)
        val m12 = -(m10 * tx + m11 * ty)
        require(listOf(m00, m01, m10, m11, m02, m12).all { it.isFinite() && kotlin.math.abs(it) < 1e9 }) {
            "Allineamento del volto non valido."
        }
        val output = ByteArray(112 * 112 * 3)
        for (y in 0 until 112) {
            // OpenCV warpAffine first rounds row and column contributions at AB_BITS=10,
            // then adds half an INTER_BITS=5 table entry before reducing precision.
            val baseX = Math.rint((m01 * y + m02) * 1024.0).toInt() + 16
            val baseY = Math.rint((m11 * y + m12) * 1024.0).toInt() + 16
            for (x in 0 until 112) {
                val fixedX = (baseX + Math.rint(m00 * x * 1024.0).toInt()) shr 5
                val fixedY = (baseY + Math.rint(m10 * x * 1024.0).toInt()) shr 5
                val left = fixedX shr 5
                val top = fixedY shr 5
                val fx = fixedX and 31
                val fy = fixedY and 31
                val weights = intArrayOf((32 - fx) * (32 - fy), fx * (32 - fy), (32 - fx) * fy, fx * fy)
                val coordinates = arrayOf(left to top, left + 1 to top, left to top + 1, left + 1 to top + 1)
                for (channel in 0..2) {
                    val shift = 16 - channel * 8
                    var sum = 0
                    for (corner in 0..3) {
                        val (px, py) = coordinates[corner]
                        if (px in 0 until width && py in 0 until height) {
                            sum += ((argb[py * width + px] ushr shift) and 255) * weights[corner]
                        }
                    }
                    output[(y * 112 + x) * 3 + channel] = ((sum + 512) shr 10).coerceIn(0, 255).toByte()
                }
            }
        }
        return output
    }
}
