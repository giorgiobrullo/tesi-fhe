package it.tesifhe.varco.session

import it.tesifhe.varco.network.Gateway
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI

/** Session API of `mobile/server/session_server.py`. Call from Dispatchers.IO. */
class SessionService(address: String, private val token: String? = null) {
    private val base: URI = Gateway.validatedBase(address)

    fun capabilities(): ServiceCapabilities {
        val json = request("GET", "capabilities")
        return ServiceCapabilities(
            publicCreation = json.optBoolean("public_creation"),
            presets = json.optJSONArray("presets").objects().map {
                GalleryPreset(it.getString("id"), it.getString("name"), it.optInt("count"),
                    it.optStringOrNull("description"), it.optStringOrNull("credits_path"))
            },
            maxGallery = json.optIntOrNull("max_gallery"),
        )
    }

    fun create(name: String, deviceName: String, presetId: String?): SessionAdmission {
        val body = JSONObject().put("name", name).put("device_name", deviceName)
        if (!presetId.isNullOrEmpty()) body.put("preset_id", presetId)
        return admission(request("POST", "sessions", body))
    }

    fun join(invite: String, deviceName: String): SessionAdmission =
        admission(request("POST", "sessions/join", JSONObject().put("invite", invite).put("device_name", deviceName)))

    fun snapshot(): RoomSnapshot = RoomSnapshot.fromJson(request("GET", "session"))

    fun invitation(): RoomInvite {
        val json = request("POST", "session/invites", JSONObject())
        return RoomInvite(json.getString("invite"), json.getDouble("expires_at"), json.getString("room_id"),
            json.optDouble("expires_in").takeIf { !it.isNaN() })
    }

    fun approve(memberId: String) = RoomSnapshot.fromJson(request("POST", "session/approve", JSONObject().put("member_id", memberId)))
    fun revoke(memberId: String) = RoomSnapshot.fromJson(request("POST", "session/revoke", JSONObject().put("member_id", memberId)))

    fun enroll(identityId: String, name: String, vector: List<Long>): RoomSnapshot = RoomSnapshot.fromJson(
        request("POST", "session/enroll", JSONObject().put("identity_id", identityId).put("name", name)
            .put("vector", JSONArray(vector))),
    )

    fun unenroll(identityId: String): RoomSnapshot =
        RoomSnapshot.fromJson(request("POST", "session/unenroll", JSONObject().put("identity_id", identityId)))

    fun leave() { request("POST", "session/leave", JSONObject()) }
    fun close() { request("POST", "session/close", JSONObject()) }

    private fun admission(json: JSONObject) = SessionAdmission(
        roomId = json.getString("room_id"),
        memberId = json.getString("member_id"),
        memberToken = json.getString("member_token"),
        role = json.getString("role"),
        demoToken = json.optStringOrNull("demo_token"),
        session = RoomSnapshot.fromJson(json.getJSONObject("session")),
    )

    private fun request(method: String, path: String, body: JSONObject? = null): JSONObject {
        val connection = URI("$base/$path").toURL().openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.requestMethod = method
        connection.connectTimeout = 20_000
        connection.readTimeout = 60_000
        connection.useCaches = false
        connection.setRequestProperty("Cache-Control", "no-store")
        token?.let { connection.setRequestProperty("Authorization", "Bearer $it") }
        try {
            if (body != null) {
                val bytes = body.toString().toByteArray()
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { it.write(bytes) }
            }
            val status = connection.responseCode
            val text = readBounded(if (status in 200..299) connection.inputStream else connection.errorStream)
            if (status !in 200..299) {
                val error = runCatching { JSONObject(text) }.getOrNull()
                throw ServerException(status, error?.optStringOrNull("code")?.take(64),
                    error?.optStringOrNull("errore")?.take(400))
            }
            return if (text.isBlank()) JSONObject() else JSONObject(text)
        } finally {
            connection.disconnect()
        }
    }

    private fun readBounded(stream: java.io.InputStream?): String {
        val output = ByteArrayOutputStream()
        stream?.use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                require(output.size() + count <= MAXIMUM_RESPONSE) { "Risposta del server troppo grande." }
                output.write(buffer, 0, count)
            }
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private companion object {
        const val MAXIMUM_RESPONSE = 1_048_576
    }
}
