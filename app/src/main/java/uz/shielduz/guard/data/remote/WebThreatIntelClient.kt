package uz.shielduz.guard.data.remote

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import uz.shielduz.guard.BuildConfig
import uz.shielduz.guard.data.local.ThreatIntelCache
import uz.shielduz.guard.data.model.CachedThreatIntelEntry
import uz.shielduz.guard.data.model.WebThreatIntelOutcome
import java.util.concurrent.TimeUnit

/**
 * Layer 2 — External Web Threat Intelligence client (VirusTotal API v3 + MalwareBazaar abuse.ch).
 *
 * Uses NO Supabase tables for malware hashes or whitelists.
 * Enforces strict 8-10s timeouts and caches definitive verdicts locally for 7 days.
 */
class WebThreatIntelClient(
    private val cache: ThreatIntelCache? = null,
    private val client: OkHttpClient = defaultHttpClient(),
    private val json: Json = NetworkClient.json,
    private val virusTotalApiKey: String = BuildConfig.VIRUSTOTAL_API_KEY.trim(),
    private val malwareBazaarApiKey: String = BuildConfig.MALWAREBAZAAR_API_KEY.trim()
) {
    val isConfigured: Boolean
        get() = virusTotalApiKey.isNotBlank() || malwareBazaarApiKey.isNotBlank()

    suspend fun lookupBySha256(sha256: String): WebThreatIntelOutcome = withContext(Dispatchers.IO) {
        val hash = sha256.trim().lowercase()
        if (hash.isEmpty()) {
            return@withContext WebThreatIntelOutcome.Unknown(hash, "Bo‘sh SHA-256")
        }

        // 1. Check 7-day local cache first
        cache?.get(hash)?.let { cached ->
            return@withContext cached.toOutcome()
        }

        var hadTransientError = false
        var vtHarmlessOutcome: WebThreatIntelOutcome.Harmless? = null
        var vtSuspiciousOutcome: WebThreatIntelOutcome.Suspicious? = null

        // 2. Primary — VirusTotal API v3
        if (virusTotalApiKey.isNotBlank()) {
            val vtCall = queryVirusTotal(hash)
            when (val vt = vtCall.outcome) {
                is WebThreatIntelOutcome.Malware -> {
                    cacheResult(vt)
                    return@withContext vt
                }
                is WebThreatIntelOutcome.Suspicious -> {
                    // Still let MalwareBazaar escalate to confirmed MALWARE if it knows the sample
                    vtSuspiciousOutcome = vt
                }
                is WebThreatIntelOutcome.Harmless -> {
                    vtHarmlessOutcome = vt
                }
                is WebThreatIntelOutcome.Unknown -> {
                    if (vtCall.isTransientError) hadTransientError = true
                }
            }
        }

        // 3. Secondary — MalwareBazaar (abuse.ch)
        if (malwareBazaarApiKey.isNotBlank()) {
            val mbCall = queryMalwareBazaar(hash)
            when (val mb = mbCall.outcome) {
                is WebThreatIntelOutcome.Malware -> {
                    cacheResult(mb)
                    return@withContext mb
                }
                is WebThreatIntelOutcome.Unknown -> {
                    if (mbCall.isTransientError) hadTransientError = true
                }
                else -> Unit
            }
        }

        // 4. Return best VirusTotal result if available
        vtSuspiciousOutcome?.let {
            cacheResult(it)
            return@withContext it
        }
        vtHarmlessOutcome?.let {
            cacheResult(it)
            return@withContext it
        }

        val unknown = WebThreatIntelOutcome.Unknown(hash)
        // Cache only definitive not-found responses — never cache offline/timeout/429 errors
        if (!hadTransientError && isConfigured) {
            cacheResult(unknown)
        }
        unknown
    }

    private data class ProviderResult(
        val outcome: WebThreatIntelOutcome,
        val isTransientError: Boolean
    )

    private fun queryVirusTotal(sha256: String): ProviderResult {
        val request = Request.Builder()
            .url("https://www.virustotal.com/api/v3/files/$sha256")
            .get()
            .header("x-apikey", virusTotalApiKey)
            .header("Accept", "application/json")
            .build()

        return runCatching {
            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()
                when (response.code) {
                    200 -> ProviderResult(parseVirusTotalResponse(sha256, body, json), isTransientError = false)
                    404 -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "Not found"), isTransientError = false)
                    429 -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "Rate limited"), isTransientError = true)
                    else -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "HTTP ${response.code}"), isTransientError = true)
                }
            }
        }.getOrElse { ex ->
            ProviderResult(WebThreatIntelOutcome.Unknown(sha256, ex.message), isTransientError = true)
        }
    }

    private fun queryMalwareBazaar(sha256: String): ProviderResult {
        val formBody = FormBody.Builder()
            .add("query", "get_info")
            .add("hash", sha256)
            .build()

        val request = Request.Builder()
            .url("https://mb-api.abuse.ch/api/v1/")
            .post(formBody)
            .header("Auth-Key", malwareBazaarApiKey)
            .header("Accept", "application/json")
            .build()

        return runCatching {
            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()
                when (response.code) {
                    200 -> {
                        val parsed = parseMalwareBazaarResponse(sha256, body, json)
                        ProviderResult(parsed, isTransientError = false)
                    }
                    429 -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "Rate limited"), isTransientError = true)
                    404 -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "Not found"), isTransientError = false)
                    else -> ProviderResult(WebThreatIntelOutcome.Unknown(sha256, "HTTP ${response.code}"), isTransientError = true)
                }
            }
        }.getOrElse { ex ->
            ProviderResult(WebThreatIntelOutcome.Unknown(sha256, ex.message), isTransientError = true)
        }
    }

    private fun cacheResult(outcome: WebThreatIntelOutcome) {
        val cacheRef = cache ?: return
        val now = System.currentTimeMillis()
        val entry = when (outcome) {
            is WebThreatIntelOutcome.Malware -> CachedThreatIntelEntry(
                sha256 = outcome.sha256,
                verdict = "malware",
                score = outcome.score,
                maliciousCount = outcome.maliciousCount,
                suspiciousCount = outcome.suspiciousCount,
                totalEngines = outcome.totalEngines,
                reason = outcome.reason,
                source = outcome.source,
                cachedAtEpochMs = now
            )
            is WebThreatIntelOutcome.Suspicious -> CachedThreatIntelEntry(
                sha256 = outcome.sha256,
                verdict = "suspicious",
                score = outcome.score,
                maliciousCount = outcome.maliciousCount,
                suspiciousCount = outcome.suspiciousCount,
                totalEngines = outcome.totalEngines,
                reason = outcome.reason,
                source = outcome.source,
                cachedAtEpochMs = now
            )
            is WebThreatIntelOutcome.Harmless -> CachedThreatIntelEntry(
                sha256 = outcome.sha256,
                verdict = "harmless",
                score = 0,
                trustBonus = outcome.trustBonus,
                harmlessCount = outcome.harmlessCount,
                totalEngines = outcome.totalEngines,
                source = outcome.source,
                cachedAtEpochMs = now
            )
            is WebThreatIntelOutcome.Unknown -> CachedThreatIntelEntry(
                sha256 = outcome.sha256,
                verdict = "unknown",
                score = 0,
                reason = outcome.reason,
                source = "none",
                cachedAtEpochMs = now
            )
        }
        cacheRef.put(entry)
    }

    private fun CachedThreatIntelEntry.toOutcome(): WebThreatIntelOutcome {
        return when (verdict) {
            "malware" -> WebThreatIntelOutcome.Malware(
                sha256 = sha256,
                score = score,
                maliciousCount = maliciousCount,
                suspiciousCount = suspiciousCount,
                totalEngines = totalEngines,
                reason = reason ?: "Known malware ($source)",
                source = source
            )
            "suspicious" -> WebThreatIntelOutcome.Suspicious(
                sha256 = sha256,
                score = score,
                maliciousCount = maliciousCount,
                suspiciousCount = suspiciousCount,
                totalEngines = totalEngines,
                reason = reason ?: "Suspicious file ($source)",
                source = source
            )
            "harmless" -> WebThreatIntelOutcome.Harmless(
                sha256 = sha256,
                harmlessCount = harmlessCount,
                totalEngines = totalEngines,
                trustBonus = trustBonus,
                source = source
            )
            else -> WebThreatIntelOutcome.Unknown(sha256, reason)
        }
    }

    companion object {
        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .writeTimeout(8, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()

        /**
         * Parses VirusTotal API v3 `/files/{sha256}` response according to strict rules:
         * - malicious >= 3 -> MALWARE (score 95..100)
         * - malicious in 1..2 || suspicious >= 3 -> SUSPICIOUS (score 55..65)
         * - malicious == 0 && harmless >= 10 -> Harmless (-30 trust bonus)
         */
        fun parseVirusTotalResponse(
            sha256: String,
            rawJson: String,
            json: Json = NetworkClient.json
        ): WebThreatIntelOutcome {
            return runCatching {
                val attributes = json.parseToJsonElement(rawJson)
                    .jsonObject["data"]
                    ?.jsonObject
                    ?.get("attributes")
                    ?.jsonObject ?: return WebThreatIntelOutcome.Unknown(sha256, "Invalid response")

                val stats = attributes["last_analysis_stats"]?.jsonObject
                    ?: return WebThreatIntelOutcome.Unknown(sha256, "Missing stats")

                val malicious = stats["malicious"]?.jsonPrimitive?.intOrNull ?: 0
                val suspicious = stats["suspicious"]?.jsonPrimitive?.intOrNull ?: 0
                val harmless = stats["harmless"]?.jsonPrimitive?.intOrNull ?: 0
                val undetected = stats["undetected"]?.jsonPrimitive?.intOrNull ?: 0
                val totalEngines = malicious + suspicious + harmless + undetected

                when {
                    malicious >= 3 -> {
                        val score = (94 + malicious.coerceAtMost(6)).coerceIn(95, 100)
                        WebThreatIntelOutcome.Malware(
                            sha256 = sha256,
                            score = score,
                            maliciousCount = malicious,
                            suspiciousCount = suspicious,
                            totalEngines = totalEngines,
                            reason = "Detected by $malicious security engines (VirusTotal)",
                            source = "virustotal"
                        )
                    }
                    malicious in 1..2 || suspicious >= 3 -> {
                        val score = (55 + (malicious * 4) + (suspicious - 2).coerceAtLeast(0))
                            .coerceIn(55, 65)
                        val detail = if (malicious > 0) {
                            "Flagged by $malicious security engines (VirusTotal)"
                        } else {
                            "Marked suspicious by $suspicious engines (VirusTotal)"
                        }
                        WebThreatIntelOutcome.Suspicious(
                            sha256 = sha256,
                            score = score,
                            maliciousCount = malicious,
                            suspiciousCount = suspicious,
                            totalEngines = totalEngines,
                            reason = detail,
                            source = "virustotal"
                        )
                    }
                    malicious == 0 && harmless >= 10 -> {
                        WebThreatIntelOutcome.Harmless(
                            sha256 = sha256,
                            harmlessCount = harmless,
                            totalEngines = totalEngines,
                            trustBonus = -30,
                            source = "virustotal"
                        )
                    }
                    else -> WebThreatIntelOutcome.Unknown(sha256, "Insufficient detections")
                }
            }.getOrElse { ex ->
                WebThreatIntelOutcome.Unknown(sha256, ex.message)
            }
        }

        /**
         * Parses MalwareBazaar (abuse.ch) `POST /api/v1/` `query=get_info` response:
         * - query_status == "ok" -> MALWARE (score 100) with returned `signature` / family name
         * - hash_not_found / anything else -> Unknown
         */
        fun parseMalwareBazaarResponse(
            sha256: String,
            rawJson: String,
            json: Json = NetworkClient.json
        ): WebThreatIntelOutcome {
            return runCatching {
                val root = json.parseToJsonElement(rawJson).jsonObject
                val status = root["query_status"]?.jsonPrimitive?.content.orEmpty()
                if (status != "ok") {
                    return WebThreatIntelOutcome.Unknown(sha256, status)
                }

                val firstEntry = root["data"]?.jsonArray?.firstOrNull()?.jsonObject
                val signature = firstEntry?.get("signature")?.jsonPrimitive?.content
                    ?.takeIf { it.isNotBlank() && it != "null" }
                val fileType = firstEntry?.get("file_type")?.jsonPrimitive?.content
                    ?.takeIf { it.isNotBlank() && it != "null" }
                val reason = when {
                    signature != null -> "MalwareBazaar: $signature"
                    fileType != null -> "MalwareBazaar: known malicious $fileType"
                    else -> "Known malware (MalwareBazaar)"
                }

                WebThreatIntelOutcome.Malware(
                    sha256 = sha256,
                    score = 100,
                    maliciousCount = 1,
                    suspiciousCount = 0,
                    totalEngines = 1,
                    reason = reason,
                    source = "malwarebazaar"
                )
            }.getOrElse { ex ->
                WebThreatIntelOutcome.Unknown(sha256, ex.message)
            }
        }
    }
}
