package it.tesifhe.varco.session

import it.tesifhe.varco.BuildConfig
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.security.MessageDigest
import java.util.Locale

/** Same wire format as the iOS client (`SessionService.swift`) and `mobile/server/sessions.py`. */
data class GalleryPreset(
    val id: String,
    val name: String,
    val count: Int,
    val description: String?,
    val creditsPath: String?,
) {
    fun creditsUrl(address: String): String? =
        if (creditsPath == "/public-gallery-credits.html") address.trimEnd('/') + creditsPath else null
}

data class ServiceCapabilities(
    val publicCreation: Boolean,
    val presets: List<GalleryPreset>,
    val maxGallery: Int?,
)

data class SessionCredentials(
    val address: String,
    val roomId: String,
    val memberId: String,
    val memberToken: String,
    val name: String,
    val demoToken: String?,
    /** When the server closes the session (seconds since 1970); absent in older saved sessions. */
    val expiresAt: Double? = null,
) {
    val id: String by lazy {
        MessageDigest.getInstance("SHA-256").digest("$address\n$roomId\n$memberId".toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    val demoUrl: String? get() = demoToken?.let { "${address.trimEnd('/')}/demo#token=$it" }

    fun toJson(): JSONObject = JSONObject()
        .put("address", address).put("room_id", roomId).put("member_id", memberId)
        .put("member_token", memberToken).put("name", name).put("demo_token", demoToken ?: JSONObject.NULL)
        .put("expires_at", expiresAt ?: JSONObject.NULL)

    companion object {
        fun fromJson(json: JSONObject) = SessionCredentials(
            address = json.getString("address"),
            roomId = json.getString("room_id"),
            memberId = json.getString("member_id"),
            memberToken = json.getString("member_token"),
            name = json.getString("name"),
            demoToken = json.optStringOrNull("demo_token"),
            expiresAt = json.optDoubleOrNull("expires_at"),
        )
    }
}

data class RoomMember(
    val memberId: String,
    val deviceName: String,
    val role: String,
    val approved: Boolean,
    val keyReady: Boolean,
    val ready: Boolean,
)

data class RoomIdentity(val identityId: String, val name: String)

data class RoomSnapshot(
    val roomId: String,
    val name: String,
    val memberId: String?,
    val role: String?,
    val closed: Boolean,
    val galleryVersion: Int,
    val presetId: String?,
    val expiresAt: Double?,
    val ready: Boolean,
    val members: List<RoomMember>,
    val gallery: List<RoomIdentity>,
    val pending: List<RoomMember>,
    val maxGallery: Int?,
    val maxMembers: Int?,
) {
    val currentMember: RoomMember? get() = members.firstOrNull { it.memberId == memberId }
    val galleryLimit: Int get() = maxGallery ?: SessionRules.DEFAULT_MAX_GALLERY
    val memberLimit: Int get() = maxMembers ?: SessionRules.DEFAULT_MAX_MEMBERS
    val isGalleryFull: Boolean get() = gallery.size >= galleryLimit
    /** The server counts every non-revoked member, pending requests included. */
    val isFull: Boolean get() = members.size >= memberLimit

    companion object {
        fun fromJson(json: JSONObject) = RoomSnapshot(
            roomId = json.getString("room_id"),
            name = json.getString("name"),
            memberId = json.optStringOrNull("member_id"),
            role = json.optStringOrNull("role"),
            closed = json.optBoolean("closed"),
            galleryVersion = json.optInt("gallery_version"),
            presetId = json.optStringOrNull("preset_id"),
            expiresAt = json.optDoubleOrNull("expires_at"),
            ready = json.optBoolean("ready"),
            members = json.optJSONArray("members").objects().map(::member),
            gallery = json.optJSONArray("gallery").objects()
                .map { RoomIdentity(it.getString("identity_id"), it.getString("name")) },
            pending = json.optJSONArray("pending").objects().map(::member),
            maxGallery = json.optIntOrNull("max_gallery"),
            maxMembers = json.optIntOrNull("max_members"),
        )

        private fun member(json: JSONObject) = RoomMember(
            memberId = json.getString("member_id"),
            deviceName = json.optString("device_name", "Dispositivo"),
            role = json.optString("role", "member"),
            approved = json.optBoolean("approved"),
            keyReady = json.optBoolean("key_ready"),
            ready = json.optBoolean("ready"),
        )
    }
}

data class SessionAdmission(
    val roomId: String,
    val memberId: String,
    val memberToken: String,
    val role: String,
    val demoToken: String?,
    val session: RoomSnapshot,
)

/** [expiresIn]: seconds left when the server answered (older servers send only the absolute time). */
data class RoomInvite(val invite: String, val expiresAt: Double, val roomId: String, val expiresIn: Double? = null)

/** An invitation link `https://host/#varco-invite=TOKEN`, validated like the iOS client. */
data class ParsedRoomInvite(val address: String, val invite: String) {
    companion object {
        private val token = Regex("[A-Za-z0-9_-]{32,256}")

        private const val NOT_AN_INVITE = "Questo non è un invito Varco. Scansiona il QR o copia il link dal foglio di invito dell’host."

        fun parse(value: String): ParsedRoomInvite {
            val text = value.trim()
            require(text.toByteArray().size <= 2048) { NOT_AN_INVITE }
            val uri = runCatching { URI(text) }.getOrNull()
                ?: throw IllegalArgumentException(NOT_AN_INVITE)
            val scheme = uri.scheme?.lowercase(Locale.ROOT)
            val host = uri.host
            val fragment = uri.rawFragment
            // Plain HTTP exactly where the network layer allows it: a local development server, debug builds only.
            val local = BuildConfig.DEBUG && host != null && it.tesifhe.varco.network.Gateway.isPrivateHost(host)
            require(
                host != null && uri.userInfo == null && uri.rawQuery == null &&
                    (uri.rawPath.isNullOrEmpty() || uri.rawPath == "/") &&
                    (scheme == "https" || (scheme == "http" && local)) &&
                    fragment != null && fragment.startsWith("varco-invite="),
            ) { NOT_AN_INVITE }
            val invite = fragment!!.removePrefix("varco-invite=")
            require(token.matches(invite)) { "L’invito è incompleto. Copia di nuovo il link o scansiona di nuovo il QR." }
            val port = if (uri.port == -1) "" else ":${uri.port}"
            return ParsedRoomInvite("$scheme://$host$port", invite)
        }
    }
}

internal fun JSONObject.optStringOrNull(key: String): String? =
    if (!has(key) || isNull(key)) null else optString(key)

internal fun JSONObject.optDoubleOrNull(key: String): Double? =
    if (!has(key) || isNull(key)) null else optDouble(key).takeIf { !it.isNaN() }

internal fun JSONObject.optIntOrNull(key: String): Int? =
    if (!has(key) || isNull(key)) null else optInt(key)

internal fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }
