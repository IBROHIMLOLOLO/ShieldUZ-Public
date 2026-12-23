package uz.shielduz.guard.protection

import android.os.Environment
import java.io.File

object MonitoredDirectories {

    /**
     * Comprehensive real-time monitoring targets covering phones and LDPlayer/emulators:
     * - /sdcard/Download, /sdcard/Downloads, /sdcard/Download/Telegram
     * - /sdcard/Telegram, /sdcard/Telegram/Telegram Documents
     * - /sdcard/Android/media/org.telegram.messenger (+ Telegram Documents)
     * - WhatsApp Documents folders
     */
    fun getAllTargetDirectories(): List<File> {
        val root = Environment.getExternalStorageDirectory()
        val downloadDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)

        val candidates = listOf(
            downloadDir,
            File(downloadDir, "Telegram"),
            File(root, "Download"),
            File(root, "Downloads"),
            File(root, "Telegram"),
            File(root, "Telegram/Telegram Documents"),
            File(root, "Android/media/org.telegram.messenger"),
            File(root, "Android/media/org.telegram.messenger/Telegram/Telegram Documents"),
            File(root, "Android/media/org.telegram.messenger.web/Telegram/Telegram Documents"),
            File(root, "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents"),
            File(root, "WhatsApp/Media/WhatsApp Documents")
        )

        return candidates.distinctBy { it.absolutePath }
    }

    fun getExistingDirectories(): List<File> {
        return getAllTargetDirectories().filter { it.exists() && it.isDirectory && it.canRead() }
    }

    fun findScannableFiles(
        maxAgeMs: Long = DEFAULT_SCAN_WINDOW_MS,
        includeAll: Boolean = false
    ): List<File> {
        val cutoff = if (includeAll) 0L else System.currentTimeMillis() - maxAgeMs
        val collected = LinkedHashMap<String, File>()

        for (dir in getExistingDirectories()) {
            val entries = dir.listFiles() ?: continue
            for (file in entries) {
                if (file.isFile &&
                    ApkHashUtils.isScannableFile(file.name) &&
                    (includeAll || file.lastModified() >= cutoff)
                ) {
                    collected[file.absolutePath] = file
                }
            }
        }
        return collected.values.sortedByDescending { it.lastModified() }
    }

    fun findRecentApks(
        maxAgeMs: Long = DEFAULT_SCAN_WINDOW_MS,
        includeAll: Boolean = false
    ): List<File> = findScannableFiles(maxAgeMs = maxAgeMs, includeAll = includeAll)

    private const val DEFAULT_SCAN_WINDOW_MS = 30L * 24L * 60L * 60L * 1000L // 30 days
}
