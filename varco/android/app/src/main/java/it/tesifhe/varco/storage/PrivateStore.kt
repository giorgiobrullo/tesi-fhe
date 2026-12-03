package it.tesifhe.varco.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import it.tesifhe.varco.session.SessionCredentials
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Local state, all excluded from backup. Session credentials and creation codes are encrypted with
 * an Android Keystore key; each session has its own key pair directory, like the iOS client.
 */
class PrivateStore(private val context: Context) {
    private val preferences = context.getSharedPreferences("varco", Context.MODE_PRIVATE)
    private val secrets = File(context.noBackupFilesDir, "secrets")
    private val keysRoot = File(context.noBackupFilesDir, "keys")

    // Sessions

    /** Synchronized with [removeSession]: both rewrite the list of saved sessions. */
    @Synchronized
    fun saveSession(value: SessionCredentials) {
        writeSecret("session.${value.id}", value.toJson().toString())
        val ids = sessionIds()
        if (value.id !in ids) preferences.edit().putString("sessionIds", (ids + value.id).joinToString(",")).apply()
        preferences.edit().putString("activeSessionId", value.id).apply()
    }

    /** Rewrites a saved session, for example to add its expiry, without making it active. */
    @Synchronized
    fun updateSession(value: SessionCredentials) {
        if (value.id in sessionIds()) writeSecret("session.${value.id}", value.toJson().toString())
    }

    fun savedSessions(): List<SessionCredentials> = sessionIds().mapNotNull { id ->
        readSecret("session.$id")?.let { runCatching { SessionCredentials.fromJson(JSONObject(it)) }.getOrNull() }
    }

    fun activeSession(): SessionCredentials? {
        val active = preferences.getString("activeSessionId", null) ?: return null
        return savedSessions().firstOrNull { it.id == active }
    }

    fun clearActive() { preferences.edit().remove("activeSessionId").apply() }

    /** Drops a session from the recent list with its credentials and key family (keys first, so none is orphaned). */
    @Synchronized
    fun removeSession(id: String) {
        keysDirectory(id).deleteRecursively()
        File(secrets, "session.$id").delete()
        preferences.edit().putString("sessionIds", sessionIds().filter { it != id }.joinToString(",")).apply()
        if (preferences.getString("activeSessionId", null) == id) clearActive()
    }

    private fun sessionIds() = preferences.getString("sessionIds", "").orEmpty().split(',').filter { it.isNotEmpty() }

    fun creationCode(address: String): String = readSecret("bootstrap.${hash(address)}").orEmpty()

    fun saveCreationCode(code: String, address: String) {
        if (code.isEmpty()) File(secrets, "bootstrap.${hash(address)}").delete()
        else writeSecret("bootstrap.${hash(address)}", code)
    }

    // Preferences

    var technicalDetails: Boolean
        get() = preferences.getBoolean("showsTechnicalDetails", true)
        set(value) { preferences.edit().putBoolean("showsTechnicalDetails", value).apply() }

    var introductionVersion: Int
        get() = preferences.getInt("researchIntroductionVersion", 0)
        set(value) { preferences.edit().putInt("researchIntroductionVersion", value).apply() }

    // Keys

    fun keysDirectory(sessionId: String) = File(keysRoot, sessionId)

    fun hasKeys(sessionId: String) =
        listOf("client.key", "server.key", "pair.json").all { File(keysDirectory(sessionId), it).isFile }

    fun newGenerationStage(): File = File(context.noBackupFilesDir, "keygen-${java.util.UUID.randomUUID()}")

    fun removeGenerationStages() {
        // Ours (`keygen-…`) and the core's own staging beside it (`.keygen-….setup-…`), which it keeps on failure.
        context.noBackupFilesDir.listFiles { file -> file.name.startsWith("keygen-") || file.name.startsWith(".keygen-") }
            ?.forEach { it.deleteRecursively() }
    }

    /** Notification access is asked once, at the first preparation the person starts. */

    /** How long the last key generation took on this device, for the notification's progress. */
    var keyGenerationMillis: Long
        get() = preferences.getLong("keyGenerationMillis", 0L)
        set(value) { preferences.edit().putLong("keyGenerationMillis", value).apply() }

    fun commitStagedKeys(staged: File, sessionId: String) {
        val destination = keysDirectory(sessionId)
        check(!destination.exists()) { "Una coppia di chiavi è già presente." }
        keysRoot.mkdirs()
        check(staged.renameTo(destination)) { "Impossibile completare la preparazione delle chiavi." }
    }

    // Encryption

    /** Synchronized: the list's expiry check and opening a session can save the same file at once. */
    @Synchronized
    private fun writeSecret(name: String, value: String) {
        secrets.mkdirs()
        // Android's secure key store can fail (locked profile, damaged keystore): an Italian message,
        // never the platform's English text or a «server certificate» one.
        val cipher = try {
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, encryptionKey()) }
        } catch (error: java.security.GeneralSecurityException) {
            throw IllegalStateException("Impossibile salvare le credenziali: l’archivio sicuro di Android non risponde. Riprova.", error)
        } catch (error: java.security.ProviderException) {
            throw IllegalStateException("Impossibile salvare le credenziali: l’archivio sicuro di Android non risponde. Riprova.", error)
        }
        val temporary = File(secrets, "$name.partial")
        temporary.writeBytes(cipher.iv + cipher.doFinal(value.toByteArray(Charsets.UTF_8)))
        privateFile(temporary)
        check(temporary.renameTo(File(secrets, name))) { "Impossibile salvare le credenziali." }
    }

    private fun readSecret(name: String): String? {
        val file = File(secrets, name)
        if (!file.isFile) return null
        val bytes = file.readBytes()
        if (bytes.size < 28) return null
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey(), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
            cipher.doFinal(bytes.copyOfRange(12, bytes.size)).toString(Charsets.UTF_8)
        }.getOrNull()
    }

    private fun encryptionKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    private fun hash(value: String) = MessageDigest.getInstance("SHA-256").digest(value.trimEnd('/').toByteArray())
        .joinToString("") { "%02x".format(it) }

    companion object {
        private const val KEY_ALIAS = "varco.sessions.v1"

        fun privateFile(file: File) {
            file.setReadable(false, false)
            file.setWritable(false, false)
            check(file.setReadable(true, true) && file.setWritable(true, true)) {
                "Impossibile proteggere un file locale."
            }
        }
    }
}
