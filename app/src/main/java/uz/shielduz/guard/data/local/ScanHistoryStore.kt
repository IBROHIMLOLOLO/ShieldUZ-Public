package uz.shielduz.guard.data.local

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uz.shielduz.guard.data.model.ScanHistoryRecord
import java.io.File

/**
 * Lightweight local persistent cache for detected APKs so the dashboard updates
 * immediately after a background scan and remains useful while offline.
 */
class ScanHistoryStore(context: Context) {

    private val lock = Any()
    private val json = Json { ignoreUnknownKeys = true }
    private val cacheFile = File(context.applicationContext.filesDir, CACHE_FILE_NAME)

    private val _records = MutableStateFlow(loadFromDisk())
    val records: StateFlow<List<ScanHistoryRecord>> = _records.asStateFlow()

    private fun loadFromDisk(): List<ScanHistoryRecord> {
        return synchronized(lock) {
            if (!cacheFile.exists()) return emptyList()
            runCatching {
                val raw = cacheFile.readText()
                if (raw.isBlank()) emptyList() else json.decodeFromString<List<ScanHistoryRecord>>(raw)
            }.getOrDefault(emptyList())
        }
    }

    private fun persist(list: List<ScanHistoryRecord>) {
        val trimmed = list.take(MAX_ITEMS)
        runCatching {
            val encoded = json.encodeToString(trimmed)
            cacheFile.writeText(encoded)
        }
        _records.value = trimmed
    }

    fun addOrUpdate(record: ScanHistoryRecord) {
        synchronized(lock) {
            val current = _records.value.toMutableList()
            current.removeAll {
                (it.sha256.isNotBlank() && it.sha256.equals(record.sha256, ignoreCase = true) &&
                    it.filePath == record.filePath) ||
                    (record.id != null && it.id == record.id)
            }
            current.add(0, record)
            val sorted = current.sortedByDescending { it.scannedAt }
            persist(sorted)
        }
    }

    fun mergeRemote(remoteRecords: List<ScanHistoryRecord>) {
        if (remoteRecords.isEmpty()) return
        synchronized(lock) {
            val merged = LinkedHashMap<String, ScanHistoryRecord>()
            (remoteRecords + _records.value).forEach { record ->
                val dedupeKey = when {
                    !record.id.isNullOrBlank() -> "id:${record.id}"
                    record.sha256.isNotBlank() -> "hash:${record.sha256.lowercase()}:${record.fileName}"
                    else -> "path:${record.filePath}:${record.scannedAt}"
                }
                if (!merged.containsKey(dedupeKey)) {
                    merged[dedupeKey] = record
                }
            }
            persist(merged.values.sortedByDescending { it.scannedAt })
        }
    }

    fun wasRecentlyScanned(sha256: String, filePath: String, withinMs: Long = DEDUPE_WINDOW_MS): Boolean {
        if (sha256.isBlank()) return false
        val nowMs = System.currentTimeMillis()
        return _records.value.any { record ->
            record.sha256.equals(sha256, ignoreCase = true) &&
                record.filePath == filePath &&
                runCatching {
                    java.time.Instant.parse(record.scannedAt).toEpochMilli()
                }.getOrDefault(0L).let { (nowMs - it) in 0L..withinMs }
        }
    }

    fun removeByPath(filePath: String) {
        synchronized(lock) {
            persist(_records.value.filterNot { it.filePath == filePath })
        }
    }

    fun clear() {
        synchronized(lock) {
            runCatching { if (cacheFile.exists()) cacheFile.delete() }
            _records.value = emptyList()
        }
    }

    companion object {
        private const val CACHE_FILE_NAME = "scan_history_cache.json"
        private const val MAX_ITEMS = 100
        private const val DEDUPE_WINDOW_MS = 24L * 60L * 60L * 1000L // 24 hours
    }
}
