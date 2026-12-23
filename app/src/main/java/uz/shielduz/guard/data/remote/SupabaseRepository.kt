package uz.shielduz.guard.data.remote

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import uz.shielduz.guard.BuildConfig
import uz.shielduz.guard.data.model.AppSettingsRecord
import uz.shielduz.guard.data.model.DeviceRecord
import uz.shielduz.guard.data.model.DeviceUpdateRequest
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.data.model.ScanInsertPayload
import uz.shielduz.guard.data.model.UserRecord
import uz.shielduz.guard.util.DateTimeUtils
import java.io.IOException

class SupabaseException(message: String, val httpCode: Int? = null, cause: Throwable? = null) :
    Exception(message, cause)

class SupabaseRepository(
    private val client: OkHttpClient = NetworkClient.httpClient,
    private val json: Json = NetworkClient.json,
    private val baseUrl: String = BuildConfig.SUPABASE_URL.trim().removeSurrounding("\"").removeSurrounding("'").trim().trimEnd('/'),
    private val anonKey: String = BuildConfig.SUPABASE_ANON_KEY.trim().removeSurrounding("\"").removeSurrounding("'").trim()
) {
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    val isConfigured: Boolean
        get() = baseUrl.isNotBlank() && baseUrl.startsWith("http") && anonKey.isNotBlank()

    private fun requireConfigured() {
        if (!isConfigured) {
            throw SupabaseException("Ilova sozlamalari (API kalit) topilmadi")
        }
    }

    /**
     * Always attaches `apikey`. Only attaches `Authorization: Bearer` when the key is a
     * standard 3-segment JWT (`eyJ...`). Newer `sb_publishable_...` keys fail PostgREST
     * with HTTP 401 if passed inside `Authorization: Bearer`.
     */
    private fun Request.Builder.withSupabaseHeaders(prefer: String? = null): Request.Builder {
        header("apikey", anonKey)
        if (isJwtKey(anonKey)) {
            header("Authorization", "Bearer $anonKey")
        }
        header("Accept", "application/json")
        if (prefer != null) {
            header("Prefer", prefer)
        }
        return this
    }

    private fun buildHttpErrorMessage(prefix: String, code: Int, rawBody: String): String {
        val reason = parseErrorReason(rawBody, json)
        return if (reason.isNotBlank()) {
            "$prefix ($code): $reason"
        } else {
            "$prefix ($code)"
        }
    }

    /**
     * Queries `devices` where `pairing_code == input` and `status == 'pending'`,
     * then updates `status = 'connected'`, `device_name = Build.MODEL`, `last_seen_at = now()`.
     */
    suspend fun pairDevice(pairingCode: String): Result<DeviceRecord> = withContext(Dispatchers.IO) {
        runCatching {
            requireConfigured()
            val normalizedCode = pairingCode.trim()
            if (normalizedCode.length != 6 || !normalizedCode.all(Char::isDigit)) {
                throw SupabaseException("6 xonali raqamli kodni to‘liq kiriting")
            }

            val queryUrl = "$baseUrl/rest/v1/devices".toHttpUrlOrNull()?.newBuilder()
                ?.addQueryParameter("pairing_code", "eq.$normalizedCode")
                ?.addQueryParameter("status", "eq.pending")
                ?.addQueryParameter("select", "id,user_id,pairing_code,device_name,status,last_seen_at")
                ?.addQueryParameter("limit", "1")
                ?.build()
                ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

            val findRequest = Request.Builder()
                .url(queryUrl)
                .get()
                .withSupabaseHeaders()
                .build()

            val matchedDevice = client.newCall(findRequest).execute().use { response ->
                val body = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    throw SupabaseException(
                        buildHttpErrorMessage("Server xatoligi", response.code, body),
                        response.code
                    )
                }
                val list = json.decodeFromString<List<DeviceRecord>>(body)
                list.firstOrNull()
                    ?: throw SupabaseException("Kod topilmadi yoki muddati tugagan")
            }

            val nowIso = DateTimeUtils.nowIsoUtc()
            val modelName = Build.MODEL.orEmpty()
            val patchPayload = json.encodeToString(
                DeviceUpdateRequest(
                    status = "connected",
                    deviceName = modelName.ifBlank { null },
                    lastSeenAt = nowIso
                )
            )

            val updateUrl = "$baseUrl/rest/v1/devices".toHttpUrlOrNull()?.newBuilder()
                ?.addQueryParameter("id", "eq.${matchedDevice.id}")
                ?.build()
                ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

            val updateRequest = Request.Builder()
                .url(updateUrl)
                .patch(patchPayload.toRequestBody(jsonMediaType))
                .withSupabaseHeaders(prefer = "return=representation")
                .build()

            client.newCall(updateRequest).execute().use { response ->
                val body = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    throw SupabaseException(
                        buildHttpErrorMessage("Qurilmani ulab bo‘lmadi", response.code, body),
                        response.code
                    )
                }
                val updated = runCatching {
                    json.decodeFromString<List<DeviceRecord>>(body).firstOrNull()
                }.getOrNull()

                updated ?: matchedDevice.copy(
                    status = "connected",
                    deviceName = modelName.ifBlank { matchedDevice.deviceName },
                    lastSeenAt = nowIso
                )
            }
        }
    }

    suspend fun touchLastSeen(deviceId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isConfigured || deviceId.isBlank()) return@runCatching
            val payload = json.encodeToString(
                mapOf("last_seen_at" to DateTimeUtils.nowIsoUtc())
            )
            val url = "$baseUrl/rest/v1/devices".toHttpUrlOrNull()?.newBuilder()
                ?.addQueryParameter("id", "eq.$deviceId")
                ?.build() ?: return@runCatching

            val request = Request.Builder()
                .url(url)
                .patch(payload.toRequestBody(jsonMediaType))
                .withSupabaseHeaders()
                .build()

            client.newCall(request).execute().close()
        }
    }

    /**
     * Resets the device status back to 'pending' (matches exact devices.status domain: pending | connected).
     */
    suspend fun unlinkDevice(deviceId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isConfigured || deviceId.isBlank()) return@runCatching
            val payload = json.encodeToString(
                DeviceUpdateRequest(
                    status = "pending",
                    lastSeenAt = DateTimeUtils.nowIsoUtc()
                )
            )
            val url = "$baseUrl/rest/v1/devices".toHttpUrlOrNull()?.newBuilder()
                ?.addQueryParameter("id", "eq.$deviceId")
                ?.build() ?: return@runCatching

            val request = Request.Builder()
                .url(url)
                .patch(payload.toRequestBody(jsonMediaType))
                .withSupabaseHeaders()
                .build()

            client.newCall(request).execute().close()
        }
    }

    /**
     * Checks whether this device row still exists and remains `connected` in Supabase.
     * Returns Kicked when deleted (`[]`) or when `status != 'connected'`.
     */
    suspend fun validateDevice(deviceId: String): DeviceValidationResult = withContext(Dispatchers.IO) {
        if (!isConfigured) {
            return@withContext DeviceValidationResult.NetworkError("API sozlamalari topilmadi")
        }
        if (deviceId.isBlank()) {
            return@withContext DeviceValidationResult.Kicked("Qurilma identifikatori mavjud emas")
        }

        val url = "$baseUrl/rest/v1/devices".toHttpUrlOrNull()?.newBuilder()
            ?.addQueryParameter("id", "eq.$deviceId")
            ?.addQueryParameter("select", "id,status,user_id")
            ?.addQueryParameter("limit", "1")
            ?.build()
            ?: return@withContext DeviceValidationResult.NetworkError("Supabase manzili noto‘g‘ri")

        val request = Request.Builder()
            .url(url)
            .get()
            .withSupabaseHeaders()
            .build()

        runCatching {
            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    return@use DeviceValidationResult.NetworkError(
                        buildHttpErrorMessage("devices HTTP", response.code, body)
                    )
                }
                val list = json.decodeFromString<List<DeviceRecord>>(body)
                val device = list.firstOrNull()
                    ?: return@use DeviceValidationResult.Kicked("Qurilma Supabase bazasidan o‘chirilgan")
                if (!device.status.equals("connected", ignoreCase = true)) {
                    return@use DeviceValidationResult.Kicked("Qurilma holati: ${device.status ?: "uzilgan"}")
                }
                DeviceValidationResult.Valid
            }
        }.getOrElse { ex ->
            DeviceValidationResult.NetworkError(ex.message ?: "Tarmoq xatoligi")
        }
    }

    /**
     * Fetches the linked user record from `users` table by `chat_id` using `select=*`
     * so `paid_until`, `expires_at`, and `subscription_expires_at` all deserialize cleanly.
     */
    suspend fun fetchUserByChatId(chatId: Long): Result<UserRecord> =
        withContext(Dispatchers.IO) {
            runCatching {
                requireConfigured()
                val url = "$baseUrl/rest/v1/users".toHttpUrlOrNull()?.newBuilder()
                    ?.addQueryParameter("chat_id", "eq.$chatId")
                    ?.addQueryParameter("select", "*")
                    ?.addQueryParameter("limit", "1")
                    ?.build()
                    ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

                val request = Request.Builder()
                    .url(url)
                    .get()
                    .withSupabaseHeaders()
                    .build()

                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    if (!response.isSuccessful) {
                        throw SupabaseException(
                            buildHttpErrorMessage("Obuna holatini olishda xatolik", response.code, body),
                            response.code
                        )
                    }
                    val list = json.decodeFromString<List<UserRecord>>(body)
                    list.firstOrNull()
                        ?: throw SupabaseException("Foydalanuvchi topilmadi")
                }
            }
        }

    /**
     * Fetches the single-row `app_settings` table where `id = 1`.
     */
    suspend fun fetchAppSettings(): Result<AppSettingsRecord> =
        withContext(Dispatchers.IO) {
            runCatching {
                requireConfigured()
                val url = "$baseUrl/rest/v1/app_settings".toHttpUrlOrNull()?.newBuilder()
                    ?.addQueryParameter("id", "eq.1")
                    ?.addQueryParameter(
                        "select",
                        "id,price_pro,price_family,price_yearly,apk_url,maintenance_mode"
                    )
                    ?.addQueryParameter("limit", "1")
                    ?.build()
                    ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

                val request = Request.Builder()
                    .url(url)
                    .get()
                    .withSupabaseHeaders()
                    .build()

                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    if (!response.isSuccessful) {
                        throw SupabaseException(
                            buildHttpErrorMessage("Ilova sozlamalarini olishda xatolik", response.code, body),
                            response.code
                        )
                    }
                    val list = json.decodeFromString<List<AppSettingsRecord>>(body)
                    list.firstOrNull()
                        ?: throw SupabaseException("app_settings qatori (id=1) topilmadi")
                }
            }
        }

    /**
     * Logs every scan result (safe, suspicious, malicious) into Supabase `device_scans` table
     * so it appears in the Bolt.new Mini App. Falls back to local storage safely if RLS blocks.
     */
    suspend fun logScanResult(entry: ScanInsertPayload): Result<ScanHistoryRecord> =
        withContext(Dispatchers.IO) {
            runCatching {
                requireConfigured()
                val url = "$baseUrl/rest/v1/device_scans".toHttpUrlOrNull()
                    ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

                val payload = json.encodeToString(entry)
                val request = Request.Builder()
                    .url(url)
                    .post(payload.toRequestBody(jsonMediaType))
                    .withSupabaseHeaders(prefer = "return=representation")
                    .build()

                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    if (!response.isSuccessful) {
                        throw SupabaseException(
                            buildHttpErrorMessage("device_scans HTTP", response.code, body),
                            response.code
                        )
                    }
                    runCatching {
                        json.decodeFromString<List<ScanHistoryRecord>>(body).firstOrNull()
                    }.getOrNull() ?: ScanHistoryRecord(
                        userId = entry.userId,
                        deviceId = entry.deviceId,
                        fileName = entry.fileName,
                        filePath = entry.filePath,
                        sha256 = entry.sha256,
                        status = entry.status,
                        riskLevel = entry.riskLevel,
                        maliciousCount = entry.maliciousCount,
                        suspiciousCount = entry.suspiciousCount,
                        totalEngines = entry.totalEngines,
                        threatLabel = entry.threatLabel,
                        riskScore = entry.riskScore,
                        dangerousPermissions = entry.dangerousPermissions,
                        packageName = entry.packageName,
                        scannedAt = entry.scannedAt
                    )
                }
            }
        }

    /**
     * Fetches recent scan results from `device_scans` for the linked `chat_id`.
     */
    suspend fun fetchRecentScans(chatId: Long, limit: Int = 40): Result<List<ScanHistoryRecord>> =
        withContext(Dispatchers.IO) {
            runCatching {
                requireConfigured()
                val url = "$baseUrl/rest/v1/device_scans".toHttpUrlOrNull()?.newBuilder()
                    ?.addQueryParameter("user_id", "eq.$chatId")
                    ?.addQueryParameter("limit", limit.toString())
                    ?.build()
                    ?: throw SupabaseException("Supabase manzili noto‘g‘ri")

                val request = Request.Builder()
                    .url(url)
                    .get()
                    .withSupabaseHeaders()
                    .build()

                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    if (!response.isSuccessful) {
                        throw IOException(buildHttpErrorMessage("device_scans HTTP", response.code, body))
                    }
                    json.decodeFromString<List<ScanHistoryRecord>>(body)
                        .sortedByDescending { it.scannedAt }
                }
            }
        }

    companion object {
        fun isJwtKey(key: String): Boolean {
            val cleaned = key.trim()
            return cleaned.startsWith("eyJ") && cleaned.count { it == '.' } == 2
        }

        fun parseErrorReason(rawBody: String, json: Json = NetworkClient.json): String {
            val trimmed = rawBody.trim()
            if (trimmed.isEmpty()) return ""
            return runCatching {
                val obj = json.parseToJsonElement(trimmed).jsonObject
                val message = obj["message"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val hint = obj["hint"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val errorDesc = obj["error_description"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val error = obj["error"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                listOfNotNull(message ?: errorDesc ?: error, hint)
                    .joinToString(" — ")
                    .take(180)
            }.getOrElse {
                trimmed.replace(Regex("\\s+"), " ").take(120)
            }
        }
    }
}
