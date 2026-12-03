package it.tesifhe.varco.network

import it.tesifhe.varco.BuildConfig
import it.tesifhe.varco.session.ServerException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URI
import java.util.Locale

data class GatewayReply(val body: ByteArray, val headersJson: String)

/**
 * Binary-only transport to the FHE endpoints of a session, authenticated with the member token.
 * This class has no API accepting a photograph or embedding.
 */
class Gateway(address: String, private val token: String) {
    private val base = validatedBase(address)

    init {
        require(token.isNotBlank() && token.none { it == '\r' || it == '\n' }) { "Credenziale della sessione non valida." }
    }

    /** A short read: the state is small, and a busy server must not hold a screen for minutes. */
    fun status(): String = request("GET", "/stato", maximumBytes = 2 * 1024 * 1024, readTimeout = 60_000)
        .body.toString(Charsets.UTF_8)

    /** The connection in progress, so a stop can close it even while a write is blocked. */
    @Volatile private var current: HttpURLConnection? = null
    @Volatile private var aborted = false

    /**
     * Closes the request in progress; a write stuck on a dead network then fails at once. Sticky:
     * a request this gateway has not opened yet fails before sending anything.
     */
    fun abort() { aborted = true; current?.disconnect() }

    private fun checkNotAborted() { if (aborted) throw java.io.IOException("Richiesta interrotta.") }

    /** [onProgress] receives bytes sent and the total; it may throw to stop the upload. */
    fun provision(evaluationKey: File, onProgress: (Long, Long) -> Unit = { _, _ -> }) {
        // The proxy answers within 190 s once the key has arrived; longer means a network gone silent,
        // which a stop after the last byte would otherwise wait out.
        request("POST", "/chiave", keyFile = evaluationKey, maximumBytes = 128 * 1024, onProgress = onProgress, readTimeout = 240_000)
    }

    fun evaluate(ciphertext: ByteArray): GatewayReply =
        request("POST", "/varco", body = ciphertext, maximumBytes = 128 * 1024)

    private fun request(
        method: String,
        path: String,
        body: ByteArray? = null,
        keyFile: File? = null,
        maximumBytes: Int,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
        /** Long only where the server computes (the encrypted evaluation, the key check). */
        readTimeout: Int = 600_000,
    ): GatewayReply {
        val connection = URI(base.toString() + path).toURL().openConnection() as HttpURLConnection
        current = connection
        checkNotAborted()
        connection.instanceFollowRedirects = false
        connection.requestMethod = method
        connection.connectTimeout = 20_000
        connection.readTimeout = readTimeout
        connection.useCaches = false
        connection.setRequestProperty("Authorization", "Bearer $token")
        connection.setRequestProperty("Accept", "application/octet-stream, application/json")
        try {
            if (body != null || keyFile != null) try {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/octet-stream")
                connection.setFixedLengthStreamingMode(keyFile?.length() ?: body!!.size.toLong())
                connection.outputStream.use { destination ->
                    // An abort that came while connecting found no socket to close.
                    checkNotAborted()
                    if (keyFile != null) {
                        val total = keyFile.length()
                        var sent = 0L
                        val buffer = ByteArray(256 * 1024)
                        keyFile.inputStream().use { input ->
                            while (true) {
                                val count = input.read(buffer)
                                if (count < 0) break
                                destination.write(buffer, 0, count)
                                sent += count
                                onProgress(sent, total)
                            }
                        }
                    } else destination.write(body!!)
                }
            } catch (writeError: java.io.IOException) {
                // A server that refuses early (unauthorised, too large) closes while the key is still
                // being sent: its answer says why, better than a broken connection.
                if (aborted) throw writeError
                val code = runCatching { connection.responseCode }.getOrNull()
                if (code == null || code in 200..299) throw writeError
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val response = ByteArrayOutputStream()
            stream?.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(response.size() + count <= maximumBytes) { "Risposta del server troppo grande." }
                    response.write(buffer, 0, count)
                }
            }
            if (code !in 200..299) {
                require(code !in 300..399) { "Il server ha richiesto un reindirizzamento non consentito." }
                val error = runCatching { JSONObject(response.toString(Charsets.UTF_8.name())) }.getOrNull()
                val message = error?.optString("errore")?.takeIf { it.isNotEmpty() }?.take(400)
                    ?: if (code == 409) "Il server usa una chiave diversa o la galleria è cambiata. Controlla la configurazione e riprova." else null
                throw ServerException(code, error?.optString("code")?.takeIf { it.isNotEmpty() }?.take(64), message)
            }
            val headers = JSONObject()
            connection.headerFields.forEach { (key, values) ->
                if (key != null && values != null) {
                    headers.put(key.lowercase(Locale.ROOT), values.joinToString(", "))
                }
            }
            return GatewayReply(response.toByteArray(), headers.toString())
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        /** HTTPS origin only; HTTP is accepted for local development hosts in debug builds. */
        fun validatedBase(address: String): URI {
            val uri = runCatching { URI(address.trim().trimEnd('/')) }
                .getOrElse { throw IllegalArgumentException("Indirizzo del server non valido.") }
            // Without a scheme (varco.esempio.it) there is no host either.
            require(!uri.host.isNullOrBlank()) { "Inserisci un indirizzo come https://varco.esempio.it." }
            require(uri.userInfo == null && uri.query == null && uri.fragment == null) {
                "Inserisci soltanto l’indirizzo del server, senza credenziali o parametri."
            }
            require(uri.path.isNullOrEmpty() || uri.path == "/") { "Usa l’indirizzo base del server." }
            val scheme = uri.scheme?.lowercase(Locale.ROOT)
            val debugLocal = BuildConfig.DEBUG && scheme == "http" && isPrivateHost(uri.host)
            require(scheme == "https" || debugLocal) {
                "Usa HTTPS. HTTP locale è disponibile soltanto nella build di sviluppo."
            }
            return URI(uri.toString().trimEnd('/'))
        }

        internal fun isPrivateHost(host: String): Boolean {
            val name = host.lowercase(Locale.ROOT).removePrefix("[").removeSuffix("]")
            if (name == "localhost" || name == "::1" || name.endsWith(".local")) return true
            val parts = name.split('.').map { it.toIntOrNull() ?: return false }
            if (parts.size != 4 || parts.any { it !in 0..255 }) return false
            return parts[0] == 10 || parts[0] == 127 ||
                (parts[0] == 192 && parts[1] == 168) ||
                (parts[0] == 172 && parts[1] in 16..31) ||
                (parts[0] == 169 && parts[1] == 254)
        }
    }
}
