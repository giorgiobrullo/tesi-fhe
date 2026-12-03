package it.tesifhe.varco.core

import android.content.Context
import it.tesifhe.varco.network.Gateway
import it.tesifhe.varco.session.ServerErrorCode
import it.tesifhe.varco.session.ServerException
import it.tesifhe.varco.session.SessionCredentials
import it.tesifhe.varco.storage.PrivateStore
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import uniffi.varco_client.KeyInfo
import uniffi.varco_client.MobileClient
import uniffi.varco_client.generateKeypair
import uniffi.varco_client.protocolInfoJson
import uniffi.varco_client.quantizeEmbeddings
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import uniffi.varco_client.MobileException

data class Verification(val authorized: Boolean, val identity: String?, val code: UInt, val exchange: ExchangeStats)

/** What travelled over the network for one recognition, for the technical details view. */
data class ExchangeStats(
    val sentBytes: Int,
    val receivedBytes: Int,
    val galleryRevision: ULong,
    /** The first bytes of the encrypted request: all the server ever receives of the face. */
    val ciphertextPrefix: List<Byte> = emptyList(),
    /** Evaluation time and bootstraps reported by the server in its response headers. */
    val serverMilliseconds: Double? = null,
    val bootstraps: Int? = null,
)

/** What the server reports about this device's evaluator (`GET /stato`). */
data class ServerKeyStatus(val fingerprint: String?, val enrolled: Int, val epoch: Long?, val revision: Long?)

/** Recognition stages, in the order the encrypted path shows them. */
enum class RecognitionStage { DEVICE, ENCRYPTION, SERVER, RESULT }

/** Call on Dispatchers.IO. Rust retains the opaque pending-request snapshot. */
class VarcoRepository(context: Context) {
    val store = PrivateStore(context)
    private val operation = Mutex()
    private var client: Pair<String, MobileClient>? = null

    /** The open session's key summary: readable while the lock is held for minutes (generation, upload). */
    @Volatile private var keyInfoCache: Pair<String, KeyInfo>? = null

    /**
     * A generation interrupted by the process ending leaves its staging folder (hundreds of MB).
     * Called once at start, off the main thread, before anything can generate.
     */
    fun sweepStaging() = store.removeGenerationStages()

    fun hasKeys(session: SessionCredentials) = store.hasKeys(session.id)

    /**
     * Removes a session from this device: credentials, key family, and its private key from memory.
     * Under the lock, so nothing can reopen the client between closing it and deleting the files.
     */
    suspend fun forget(sessionId: String) = operation.withLock {
        client?.let { (id, value) -> if (id == sessionId) { value.close(); client = null } }
        if (keyInfoCache?.first == sessionId) keyInfoCache = null
        store.removeSession(sessionId)
    }

    /** A request (often a recognition the person cancelled) still holds the lock. */
    val isBusy get() = operation.isLocked

    /**
     * Generates this session's key pair on the device; the private key never leaves it.
     * [beforeCommit] runs once the pair exists and may throw to discard it: a stopped preparation
     * never leaves a half-installed key family.
     */
    suspend fun prepareKeys(session: SessionCredentials, beforeCommit: () -> Unit = {}) = operation.withLock {
        if (store.hasKeys(session.id)) return@withLock
        check(!store.keysDirectory(session.id).exists()) {
            "Le chiavi salvate per questa sessione non sono complete. I file esistenti sono stati conservati; esci dalla sessione e unisciti di nuovo."
        }
        val stage = store.newGenerationStage()
        try {
            // The core's worker threads inherit this priority: a little below the interface's.
            withThreadPriority(KEYGEN_PRIORITY) { generateKeypair(stage.absolutePath) }
            val staged = MobileClient(stage.absolutePath).use { it.keyInfo() }
            beforeCommit()
            store.commitStagedKeys(stage, session.id)
            // The summary is known already: the screens read it without waiting for the upload that follows.
            val installed = store.keysDirectory(session.id).absolutePath
            fun moved(path: String) = path.replace(stage.absolutePath, installed)
            keyInfoCache = session.id to staged.copy(clientKeyPath = moved(staged.clientKeyPath),
                evaluationKeyPath = moved(staged.evaluationKeyPath), pairingManifestPath = moved(staged.pairingManifestPath))
        } finally {
            // This directory belongs only to this attempt, with the core's staging beside it (kept by
            // the core when generation fails); an installed pair is never removed.
            if (stage.exists()) stage.deleteRecursively()
            stage.parentFile?.listFiles { file -> file.name.startsWith(".${stage.name}.") }?.forEach { it.deleteRecursively() }
        }
    }

    suspend fun keyInfo(session: SessionCredentials): KeyInfo? {
        if (!store.hasKeys(session.id)) return null
        keyInfoCache?.let { (id, info) -> if (id == session.id) return info }
        // Never queued behind minutes of work (generation, upload): the screens ask again later.
        if (!operation.tryLock()) return null
        return try { clientFor(session).keyInfo().also { keyInfoCache = session.id to it } } finally { operation.unlock() }
    }

    /**
     * Uploads the evaluation key unless the server already holds this device's key, then checks the
     * fingerprint it reports. Returns whether the server is ready for recognition.
     */
    suspend fun connect(session: SessionCredentials, onUpload: (Long, Long) -> Unit = { _, _ -> }): Boolean = operation.withLock {
        val info = clientFor(session).keyInfo().also { keyInfoCache = session.id to it }
        val gateway = Gateway(session.address, session.memberToken)
        var state = serverState(gateway)
        if (fingerprint(state) != info.evaluationKeySha256) {
            check(!state.optBoolean("chiave", false)) {
                "Il server ha una chiave diversa da quella di questo dispositivo. Esci dalla sessione e unisciti di nuovo con un nuovo invito."
            }
            // A stop closes the connection itself: on a network gone silent a write can block for many
            // minutes, and the progress callback, the other way to stop, only runs between writes.
            // Once the last byte is sent the server is checking the key: a stop then waits for its
            // answer, as during the other checks, rather than discarding a key the server accepts.
            currentCoroutineContext().ensureActive()
            val sent = AtomicBoolean(false)
            // A child of the caller's job, not a scope of its own: a scope would throw on return once
            // stopped, dropping the answer this waits for.
            val watcher = CoroutineScope(currentCoroutineContext()).launch(start = CoroutineStart.UNDISPATCHED) {
                try { awaitCancellation() } finally { if (!sent.get()) gateway.abort() }
            }
            try {
                // Bound by the network: the upload yields the processor to the interface.
                withThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND) { gateway.provision(File(info.evaluationKeyPath)) { done, total ->
                    if (done < total) onUpload(done, total)
                    else {
                        // Every byte is on its way: a stop raised by the last report no longer cuts it off.
                        sent.set(true)
                        try { onUpload(done, total) } catch (_: CancellationException) { }
                    }
                } }
            } finally { sent.set(true); watcher.cancel() }
            state = serverState(gateway)
        }
        check(state.optBoolean("chiave", false) && fingerprint(state) == info.evaluationKeySha256) {
            "Il server non conferma la chiave di valutazione di questo dispositivo."
        }
        state.optInt("iscritti", 0) > 0 && state.opt("execution_mode") is String
    }

    /**
     * The evaluator state for this device: the fingerprint the server computed for the evaluation
     * key it received, and the gallery it holds.
     */
    fun serverKeyStatus(session: SessionCredentials): ServerKeyStatus {
        val state = serverState(Gateway(session.address, session.memberToken))
        fun long(key: String) = if (state.has(key) && !state.isNull(key)) state.optLong(key) else null
        return ServerKeyStatus(
            fingerprint = fingerprint(state).takeIf { state.optBoolean("chiave", false) && it.isNotEmpty() },
            enrolled = state.optInt("iscritti", 0), epoch = long("epoch"), revision = long("revision"),
        )
    }

    /** Enrollment template: the plaintext integer vector the server stores in the gallery. */
    fun quantize(rawEmbeddings: FloatArray, frames: Int): List<Long> =
        quantizeEmbeddings(rawEmbeddings.toList(), frames.toUInt(), quantizationScale())

    suspend fun verify(
        session: SessionCredentials,
        rawEmbeddings: FloatArray,
        frames: Int,
        onStage: (RecognitionStage) -> Unit,
    ): Verification = operation.withLock {
        val local = clientFor(session)
        val gateway = Gateway(session.address, session.memberToken)
        onStage(RecognitionStage.ENCRYPTION)
        val quantized = quantizeEmbeddings(rawEmbeddings.toList(), frames.toUInt(), quantizationScale())
        val status = gateway.status()
        val parsed = runCatching { JSONObject(status) }.getOrNull()
        // The server's evaluator lost this device's key (it restarted): the device must prepare again.
        if (parsed != null && parsed.has("chiave") && !parsed.optBoolean("chiave")) throw ServerException(409, ServerErrorCode.KEY_MISSING.code, null)
        // An empty gallery (the host removed the last face meanwhile) is not an incompatible server.
        check(parsed?.optInt("iscritti", -1) != 0) { ServerErrorCode.GALLERY_NOT_READY.message }
        val prepared = local.prepareRequest(quantized, status)
        try {
            onStage(RecognitionStage.SERVER)
            val reply = gateway.evaluate(prepared.ciphertext)
            onStage(RecognitionStage.RESULT)
            val decoded = try {
                local.completeResponse(prepared.requestId, reply.body, reply.headersJson)
            } catch (error: MobileException.Protocol) {
                // The gallery changed between the request and the answer (another device enrolled): retry.
                // Other contract errors (an incompatible server, a proxy stripping headers) stay as they are.
                val detail = error.message.orEmpty()
                val galleryMoved = "different gallery snapshot" in detail ||
                    Regex("response header x-(pbs|ks|marginals|pfks|initial-samples) differs").containsMatchIn(detail)
                if (galleryMoved) throw IllegalStateException(ServerErrorCode.GALLERY_CHANGED.message, error) else throw error
            }
            val headers = JSONObject(reply.headersJson)
            Verification(decoded.authorized, decoded.identity, decoded.code,
                ExchangeStats(prepared.ciphertext.size, reply.body.size, decoded.galleryRevision,
                    ciphertextPrefix = prepared.ciphertext.take(48),
                    serverMilliseconds = headers.optString("x-tempo-ms").toDoubleOrNull(),
                    bootstraps = headers.optString("x-pbs").toIntOrNull()))
        } catch (error: Throwable) {
            runCatching { local.cancelRequest(prepared.requestId) }
            throw error
        }
    }

    private fun fingerprint(state: JSONObject): String =
        if (!state.has("chiave_sha256") || state.isNull("chiave_sha256")) "" else state.optString("chiave_sha256")

    /** `GET /stato`, rejected unless the key fields are consistent (a 64-digit hex fingerprint). */
    private fun serverState(gateway: Gateway): JSONObject {
        // Network and HTTP errors pass through as they are (offline, session ended); only the body is judged.
        val body = gateway.status()
        val state = runCatching { JSONObject(body) }.getOrNull()
        // A JSON null reads as the text "null" through optString.
        val hash = state?.let(::fingerprint).orEmpty()
        val valid = state != null && state.has("chiave") && if (state.optBoolean("chiave")) {
            hash.length == 64 && hash.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        } else hash.isEmpty()
        check(valid) { "Il server ha risposto in modo non valido." }
        return state!!
    }

    private fun clientFor(session: SessionCredentials): MobileClient {
        client?.let { (id, value) -> if (id == session.id) return value else value.close() }
        // Dropped before opening the next: if that fails, no closed client is handed out later.
        client = null
        return MobileClient(store.keysDirectory(session.id).absolutePath).also { client = session.id to it }
    }

    private fun quantizationScale(): Double {
        val protocol = JSONObject(protocolInfoJson())
        return when {
            protocol.has("scale") -> protocol.getDouble("scale")
            protocol.has("scala") -> protocol.getDouble("scala")
            protocol.has("quantization_scale") -> protocol.getDouble("quantization_scale")
            else -> throw IllegalStateException("Il core non dichiara la scala biometrica richiesta.")
        }
    }
}

/** Nice 5: below the interface (0, and -10 for its main thread) without the background group's small cores. */
private const val KEYGEN_PRIORITY = 5

/** Runs [block] on this thread at [priority], then restores the previous one (I/O threads are shared). */
private inline fun <T> withThreadPriority(priority: Int, block: () -> T): T {
    val previous = android.os.Process.getThreadPriority(android.os.Process.myTid())
    android.os.Process.setThreadPriority(priority)
    try {
        return block()
    } finally {
        android.os.Process.setThreadPriority(previous)
    }
}
