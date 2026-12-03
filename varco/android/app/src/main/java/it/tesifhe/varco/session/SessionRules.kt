package it.tesifhe.varco.session

/**
 * Rules the session server enforces (`mobile/server/sessions.py`), checked before a request so the
 * app can explain them instead of showing a rejection afterwards. Mirrors iOS `SessionRules.swift`.
 */
object SessionRules {
    /** Server defaults, used when an older server does not report its limits. */
    const val DEFAULT_MAX_GALLERY = 256
    const val DEFAULT_MAX_MEMBERS = 16
    const val MAX_LABEL_LENGTH = 80

    /** `label()`: after trimming, 1…80 code points and no control characters. Empty returns null. */
    fun labelProblem(value: String): String? {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return null
        // Python's len() counts code points, not UTF-16 units or grapheme clusters.
        if (trimmed.codePointCount(0, trimmed.length) > MAX_LABEL_LENGTH) return "Usa al massimo $MAX_LABEL_LENGTH caratteri."
        if (trimmed.codePoints().anyMatch { it < 32 || it == 127 }) return "Rimuovi gli a capo e i caratteri di controllo."
        return null
    }

    fun isValidLabel(value: String) = value.isNotBlank() && labelProblem(value) == null

    /** `enroll()`: 512 integers in -3…3, not all zero, squared norm at most 1024. */
    fun templateIsInDomain(vector: List<Long>) =
        vector.size == 512 && vector.all { it in -3L..3L } && vector.any { it != 0L } &&
            vector.sumOf { it * it } <= 1024L
}
