package uz.shielduz.guard.protection

import kotlinx.coroutines.delay
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

object ApkHashUtils {

    private const val BUFFER_SIZE = 64 * 1024 // 64 KB streaming buffer

    private val SCANNABLE_EXTENSIONS = setOf(".apk", ".xapk", ".apkm", ".zip")
    private val EICAR_FILENAMES = setOf("eicar.com", "eicar.com.txt", "eicar_com.zip")

    fun computeSha256(file: File): String? {
        if (!file.exists() || !file.isFile || !file.canRead()) return null
        return runCatching {
            FileInputStream(file).use { input ->
                computeSha256(input)
            }
        }.getOrNull()
    }

    fun computeSha256(inputStream: InputStream): String? {
        return runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(BUFFER_SIZE)
            while (true) {
                val read = inputStream.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
            digest.digest().toHexString()
        }.getOrNull()
    }

    fun isApkFile(fileName: String): Boolean {
        return fileName.endsWith(".apk", ignoreCase = true) && !fileName.startsWith(".")
    }

    fun isScannableFile(fileName: String): Boolean {
        if (fileName.isBlank() || fileName.startsWith(".")) return false
        val lower = fileName.lowercase()
        if (SCANNABLE_EXTENSIONS.any { lower.endsWith(it) }) return true
        if (lower in EICAR_FILENAMES) return true
        if (lower.contains("eicar")) return true
        return false
    }

    /**
     * Waits briefly for a freshly downloaded file's size to stop changing so we don't
     * hash a partially written file.
     */
    suspend fun awaitStableFile(file: File, maxAttempts: Int = 5, intervalMs: Long = 500L): Boolean {
        if (!file.exists() || !file.isFile) return false
        var lastSize = file.length()
        repeat(maxAttempts) {
            delay(intervalMs)
            if (!file.exists() || !file.isFile) return false
            val currentSize = file.length()
            if (currentSize > 0L && currentSize == lastSize && file.canRead()) {
                return true
            }
            lastSize = currentSize
        }
        return file.exists() && file.isFile && file.length() > 0L && file.canRead()
    }

    private fun ByteArray.toHexString(): String {
        val hexChars = "0123456789abcdef"
        val result = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            result[i * 2] = hexChars[v ushr 4]
            result[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(result)
    }
}
