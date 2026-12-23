package uz.shielduz.guard.data.local

import android.content.Context
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uz.shielduz.guard.data.model.CachedThreatIntelEntry

/**
 * 7-day local hash cache keyed by `file_sha256` so repeated scans do not waste
 * VirusTotal / MalwareBazaar API quota.
 */
class ThreatIntelCache(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE
    )
    private val json = Json { ignoreUnknownKeys = true }

    fun get(sha256: String, nowMs: Long = System.currentTimeMillis()): CachedThreatIntelEntry? {
        val key = sha256.trim().lowercase()
        if (key.isEmpty()) return null
        val raw = prefs.getString(key, null) ?: return null
        val entry = runCatching { json.decodeFromString<CachedThreatIntelEntry>(raw) }.getOrNull()
            ?: return null

        val ageMs = nowMs - entry.cachedAtEpochMs
        if (ageMs < 0L || ageMs > CACHE_TTL_MS) {
            prefs.edit().remove(key).apply()
            return null
        }
        return entry
    }

    fun put(entry: CachedThreatIntelEntry) {
        val key = entry.sha256.trim().lowercase()
        if (key.isEmpty()) return
        runCatching {
            val encoded = json.encodeToString(entry.copy(sha256 = key))
            prefs.edit().putString(key, encoded).apply()
        }
    }

    fun clear() {
        prefs.edit().clear().apply()
    }

    companion object {
        private const val PREFS_NAME = "shielduz_threat_intel_cache"
        const val CACHE_TTL_MS = 7L * 24L * 60L * 60L * 1000L // 7 days
    }
}
