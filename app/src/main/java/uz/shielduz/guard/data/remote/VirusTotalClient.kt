package uz.shielduz.guard.data.remote

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import uz.shielduz.guard.BuildConfig
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.data.model.VirusTotalOutcome
import java.io.File

class VirusTotalClient(
    private val client: OkHttpClient = NetworkClient.httpClient,
    private val json: Json = NetworkClient.json,
    private val apiKey: String = BuildConfig.VIRUSTOTAL_API_KEY.trim()
) {
    val isConfigured: Boolean
        get() = apiKey.isNotBlank()

    suspend fun lookupFileBySha256(
        sha256: String,
        fileForUploadFallback: File? = null
    ): VirusTotalOutcome = withContext(Dispatchers.IO) {
        val cleanHash = sha256.trim().lowercase()
        if (!isConfigured) {
            return@withContext VirusTotalOutcome.Error(
                cleanHash,
                "ShieldUZ skaner API kaliti kiritilmagan"
            )
        }

        val request = Request.Builder()
            .url("https://www.virustotal.com/api/v3/files/$cleanHash")
            .get()
            .header("x-apikey", apiKey)
            .header("Accept", "application/json")
            .build()

        val initialOutcome = runCatching {
            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()
                when (response.code) {
                    200 -> parseReport(cleanHash, body, json)
                    404 -> VirusTotalOutcome.NotFound(cleanHash)
                    429 -> VirusTotalOutcome.RateLimited(cleanHash)
                    else -> VirusTotalOutcome.Error(
                        cleanHash,
                        "ShieldUZ skaner HTTP ${response.code}"
                    )
                }
            }
        }.getOrElse { ex ->
            VirusTotalOutcome.Error(
                cleanHash,
                ex.message ?: "Tarmoq xatoligi"
            )
        }

        // Upload fallback for unknown files under 32 MB
        if (initialOutcome is VirusTotalOutcome.NotFound &&
            fileForUploadFallback != null &&
            fileForUploadFallback.exists() &&
            fileForUploadFallback.isFile &&
            fileForUploadFallback.length() in 1L..MAX_UPLOAD_BYTES
        ) {
            return@withContext uploadAndPoll(cleanHash, fileForUploadFallback)
        }

        initialOutcome
    }

    private suspend fun uploadAndPoll(sha256: String, file: File): VirusTotalOutcome {
        val uploadBody = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart(
                "file",
                file.name,
                file.asRequestBody("application/octet-stream".toMediaType())
            )
            .build()

        val uploadRequest = Request.Builder()
            .url("https://www.virustotal.com/api/v3/files")
            .post(uploadBody)
            .header("x-apikey", apiKey)
            .header("Accept", "application/json")
            .build()

        val analysisId = runCatching {
            client.newCall(uploadRequest).execute().use { response ->
                if (!response.isSuccessful) return@use null
                val body = response.body?.string().orEmpty()
                json.parseToJsonElement(body)
                    .jsonObject["data"]
                    ?.jsonObject
                    ?.get("id")
                    ?.jsonPrimitive
                    ?.content
            }
        }.getOrNull() ?: return VirusTotalOutcome.NotFound(sha256)

        // Brief poll for quick cloud verdict
        repeat(MAX_POLL_ATTEMPTS) {
            delay(POLL_INTERVAL_MS)
            val pollReq = Request.Builder()
                .url("https://www.virustotal.com/api/v3/analyses/$analysisId")
                .get()
                .header("x-apikey", apiKey)
                .header("Accept", "application/json")
                .build()

            val polled = runCatching {
                client.newCall(pollReq).execute().use { response ->
                    if (!response.isSuccessful) return@use null
                    val body = response.body?.string().orEmpty()
                    parseAnalysisReport(sha256, body, json)
                }
            }.getOrNull()

            if (polled != null) {
                return polled
            }
        }

        return VirusTotalOutcome.NotFound(sha256)
    }

    companion object {
        const val MAX_UPLOAD_BYTES = 32L * 1024L * 1024L // 32 MB
        private const val MAX_POLL_ATTEMPTS = 3
        private const val POLL_INTERVAL_MS = 4_000L

        fun parseReport(sha256: String, rawJson: String, json: Json = NetworkClient.json): VirusTotalOutcome {
            return runCatching {
                val root = json.parseToJsonElement(rawJson).jsonObject
                val attributes = root["data"]?.jsonObject?.get("attributes")?.jsonObject
                    ?: return VirusTotalOutcome.Error(sha256, "ShieldUZ skaner javobi noto‘g‘ri")

                val stats = attributes["last_analysis_stats"]?.jsonObject
                val malicious = stats?.get("malicious")?.jsonPrimitive?.intOrNull ?: 0
                val suspicious = stats?.get("suspicious")?.jsonPrimitive?.intOrNull ?: 0
                val harmless = stats?.get("harmless")?.jsonPrimitive?.intOrNull ?: 0
                val undetected = stats?.get("undetected")?.jsonPrimitive?.intOrNull ?: 0
                val timeout = stats?.get("timeout")?.jsonPrimitive?.intOrNull ?: 0
                val failure = stats?.get("failure")?.jsonPrimitive?.intOrNull ?: 0

                val totalEngines = (malicious + suspicious + harmless + undetected + timeout + failure)
                    .coerceAtLeast(malicious + suspicious + harmless + undetected)

                val threatLabel = attributes["popular_threat_classification"]
                    ?.jsonObject
                    ?.get("suggested_threat_label")
                    ?.jsonPrimitive
                    ?.content
                    ?.takeIf { it.isNotBlank() }

                val riskLevel = classifyRisk(malicious, suspicious, threatLabel)

                VirusTotalOutcome.Analyzed(
                    sha256 = sha256,
                    malicious = malicious,
                    suspicious = suspicious,
                    harmless = harmless,
                    undetected = undetected,
                    totalEngines = totalEngines,
                    threatLabel = threatLabel,
                    riskLevel = riskLevel
                )
            }.getOrElse { ex ->
                VirusTotalOutcome.Error(sha256, ex.message ?: "Tahlil xatoligi")
            }
        }

        fun parseAnalysisReport(sha256: String, rawJson: String, json: Json = NetworkClient.json): VirusTotalOutcome? {
            return runCatching {
                val attributes = json.parseToJsonElement(rawJson)
                    .jsonObject["data"]
                    ?.jsonObject
                    ?.get("attributes")
                    ?.jsonObject ?: return null

                val status = attributes["status"]?.jsonPrimitive?.content.orEmpty()
                if (status != "completed") return null

                val stats = attributes["stats"]?.jsonObject ?: return null
                val malicious = stats["malicious"]?.jsonPrimitive?.intOrNull ?: 0
                val suspicious = stats["suspicious"]?.jsonPrimitive?.intOrNull ?: 0
                val harmless = stats["harmless"]?.jsonPrimitive?.intOrNull ?: 0
                val undetected = stats["undetected"]?.jsonPrimitive?.intOrNull ?: 0
                val totalEngines = malicious + suspicious + harmless + undetected

                VirusTotalOutcome.Analyzed(
                    sha256 = sha256,
                    malicious = malicious,
                    suspicious = suspicious,
                    harmless = harmless,
                    undetected = undetected,
                    totalEngines = totalEngines,
                    threatLabel = null,
                    riskLevel = classifyRisk(malicious, suspicious, null)
                )
            }.getOrNull()
        }

        /**
         * Strict cloud verdict rule:
         * Flag as HIGH (Xavfli) if malicious >= 1 OR suspicious >= 2.
         */
        fun classifyRisk(malicious: Int, suspicious: Int, threatLabel: String?): RiskLevel {
            return when {
                malicious >= 1 || suspicious >= 2 -> RiskLevel.HIGH
                suspicious == 1 -> RiskLevel.MEDIUM
                else -> RiskLevel.SAFE
            }
        }
    }
}
