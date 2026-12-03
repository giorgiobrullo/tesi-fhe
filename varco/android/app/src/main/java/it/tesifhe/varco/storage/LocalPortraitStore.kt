package it.tesifhe.varco.storage

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import java.io.File
import java.security.MessageDigest
import java.util.UUID

/**
 * Face thumbnails of identities enrolled from this device, shown only here. App-private storage
 * excluded from backup, never transmitted; one folder per room, removed with it.
 */
class LocalPortraitStore(context: Context) {
    private val base = File(context.noBackupFilesDir, "enrolled-portraits")

    fun save(portrait: Bitmap, identityId: String, roomId: String) {
        val file = file(identityId, roomId) ?: return
        file.parentFile?.mkdirs()
        val temporary = File(file.parentFile, "${file.name}.partial")
        runCatching {
            temporary.outputStream().use { portrait.compress(Bitmap.CompressFormat.JPEG, 80, it) }
            PrivateStore.privateFile(temporary)
            check(temporary.renameTo(file))
        }.onFailure { temporary.delete() }
    }

    fun load(identityId: String, roomId: String): Bitmap? =
        file(identityId, roomId)?.takeIf { it.isFile }?.let { BitmapFactory.decodeFile(it.path) }

    /** Whether this phone enrolled the identity: only then does it keep a thumbnail. */
    fun has(identityId: String, roomId: String): Boolean = file(identityId, roomId)?.isFile == true

    /** Removes thumbnails of identities that are no longer in the room's gallery. */
    fun prune(roomId: String, keeping: Set<String>) {
        // Finished thumbnails only: a save in progress (`.partial`) belongs to an enrollment newer than the snapshot.
        val now = System.currentTimeMillis()
        folder(roomId).listFiles()?.forEach {
            if (it.extension == "jpg" && it.nameWithoutExtension !in keeping) it.delete()
            // A save the process never finished (a face crop): gone after a minute.
            else if (it.extension == "partial" && now - it.lastModified() > 60_000) it.delete()
        }
    }

    fun removeRoom(roomId: String) { folder(roomId).deleteRecursively() }

    // Room folders are hashed so server-chosen identifiers never become path components.
    private fun folder(roomId: String) = File(base, MessageDigest.getInstance("SHA-256")
        .digest(roomId.toByteArray()).take(8).joinToString("") { "%02x".format(it) })

    private fun file(identityId: String, roomId: String): File? {
        // Enrollment identifiers are lowercase UUIDs; anything else is not a local enrollment.
        val valid = runCatching { UUID.fromString(identityId).toString() == identityId }.getOrDefault(false)
        return if (valid) File(folder(roomId), "$identityId.jpg") else null
    }
}
