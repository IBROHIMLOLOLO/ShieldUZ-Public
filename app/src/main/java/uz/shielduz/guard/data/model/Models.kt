package uz.shielduz.guard.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import uz.shielduz.guard.util.DateTimeUtils
import java.time.Instant

@Serializable
data class DeviceRecord(
    val id: String,
    @SerialName("user_id") val userId: Long,
    @SerialName("pairing_code") val pairingCode: String? = null,
    @SerialName("device_name") val deviceName: String? = null,
    val status: String? = null,
    @SerialName("last_seen_at") val lastSeenAt: String? = null
)

@Serializable
data class DeviceUpdateRequest(
    val status: String,
    @SerialName("device_name") val deviceName: String? = null,
    @SerialName("last_seen_at") val lastSeenAt: String
)

@Serializable
data class UserRecord(
    @SerialName("chat_id") val chatId: Long,
    val username: String? = null,
    @SerialName("full_name") val fullName: String? = null,
    @SerialName("paid_until") val paidUntil: String? = null,
    @SerialName("expires_at") val expiresAt: String? = null,
    @SerialName("subscription_expires_at") val subscriptionExpiresAt: String? = null,
    val role: String? = null,
    val plan: String? = null,
    val login: String? = null,
    val phone: String? = null
) {
    val effectiveExpiry: String?
        get() = paidUntil?.takeIf { it.isNotBlank() }
            ?: subscriptionExpiresAt?.takeIf { it.isNotBlank() }
            ?: expiresAt?.takeIf { it.isNotBlank() }
}

@Serializable
data class AppSettingsRecord(
    val id: Int = 1,
    @SerialName("price_pro") val pricePro: Double? = null,
    @SerialName("price_family") val priceFamily: Double? = null,
    @SerialName("price_yearly") val priceYearly: Double? = null,
    @SerialName("apk_url") val apkUrl: String? = null,
    @SerialName("maintenance_mode") val maintenanceMode: Boolean = false
)

/**
 * Payload logged to Supabase `device_scans` table so scans appear in the Bolt.new Mini App.
 */
@Serializable
data class ScanInsertPayload(
    @SerialName("user_id") val userId: Long,
    @SerialName("device_id") val deviceId: String,
    @SerialName("file_name") val fileName: String,
    @SerialName("file_path") val filePath: String,
    val sha256: String,
    val status: String,
    @SerialName("risk_level") val riskLevel: String,
    @SerialName("malicious_count") val maliciousCount: Int,
    @SerialName("suspicious_count") val suspiciousCount: Int,
    @SerialName("total_engines") val totalEngines: Int,
    @SerialName("threat_label") val threatLabel: String? = null,
    @SerialName("risk_score") val riskScore: Int = 0,
    @SerialName("dangerous_permissions") val dangerousPermissions: List<String> = emptyList(),
    @SerialName("package_name") val packageName: String? = null,
    @SerialName("scanned_at") val scannedAt: String
)

@Serializable
data class ScanHistoryRecord(
    val id: String? = null,
    @SerialName("user_id") val userId: Long? = null,
    @SerialName("device_id") val deviceId: String? = null,
    @SerialName("file_name") val fileName: String = "",
    @SerialName("file_path") val filePath: String = "",
    val sha256: String = "",
    val status: String = "unknown",
    @SerialName("risk_level") val riskLevel: String = RiskLevel.UNKNOWN.wireValue,
    @SerialName("malicious_count") val maliciousCount: Int = 0,
    @SerialName("suspicious_count") val suspiciousCount: Int = 0,
    @SerialName("total_engines") val totalEngines: Int = 0,
    @SerialName("threat_label") val threatLabel: String? = null,
    @SerialName("risk_score") val riskScore: Int = 0,
    @SerialName("dangerous_permissions") val dangerousPermissions: List<String> = emptyList(),
    @SerialName("package_name") val packageName: String? = null,
    @SerialName("scanned_at") val scannedAt: String = ""
) {
    val risk: RiskLevel
        get() = RiskLevel.fromWire(riskLevel, status, maliciousCount, suspiciousCount)

    val isThreat: Boolean
        get() = risk == RiskLevel.HIGH || risk == RiskLevel.MEDIUM
}

enum class RiskLevel(
    val wireValue: String,
    val labelUz: String,
    val badgeUz: String,
    val severity: Int
) {
    UNKNOWN("unknown", "Noma’lum", "Noma’lum", 0),
    SAFE("safe", "Xavfsiz", "Xavfsiz", 1),
    LOW("low", "Past xavf", "Shubhali", 2),
    MEDIUM("medium", "Shubhali", "Shubhali", 3),
    HIGH("high", "Xavfli", "Xavfli", 4);

    companion object {
        fun max(a: RiskLevel, b: RiskLevel): RiskLevel = if (a.severity >= b.severity) a else b

        fun fromWire(
            riskLevel: String?,
            status: String? = null,
            maliciousCount: Int = 0,
            suspiciousCount: Int = 0
        ): RiskLevel {
            return when (riskLevel?.lowercase()) {
                "high", "critical", "malicious", "mod_or_tampered" -> HIGH
                "medium", "moderate", "suspicious" -> MEDIUM
                "low" -> LOW
                "safe", "clean", "harmless" -> SAFE
                "unknown" -> UNKNOWN
                else -> when {
                    maliciousCount >= 1 || suspiciousCount >= 2 -> HIGH
                    suspiciousCount == 1 -> MEDIUM
                    status.equals("malicious", ignoreCase = true) -> HIGH
                    status.equals("mod_or_tampered", ignoreCase = true) -> HIGH
                    status.equals("suspicious", ignoreCase = true) -> MEDIUM
                    status.equals("safe", ignoreCase = true) -> SAFE
                    else -> UNKNOWN
                }
            }
        }
    }
}

object SubscriptionEvaluator {
    private val TEAM_ROLES = setOf("owner", "admin", "manager")

    fun isOwnerOrAdminUnlimited(role: String?, plan: String?): Boolean {
        return role.equals("owner", ignoreCase = true) ||
            role.equals("admin", ignoreCase = true) ||
            plan.equals("owner_unlimited", ignoreCase = true)
    }

    fun isTeamRole(role: String?): Boolean {
        return role?.lowercase() in TEAM_ROLES
    }

    fun isSubscriptionActive(
        role: String?,
        plan: String?,
        paidUntil: String?,
        now: Instant = Instant.now()
    ): Boolean {
        if (isOwnerOrAdminUnlimited(role, plan)) return true
        val normalizedPlan = plan?.trim()?.lowercase().orEmpty()
        if (normalizedPlan.isEmpty() || normalizedPlan == "free") return false
        return DateTimeUtils.isAfterNow(paidUntil, now)
    }

    fun isMaintenanceBlocked(role: String?, maintenanceMode: Boolean): Boolean {
        if (!maintenanceMode) return false
        return !isTeamRole(role)
    }

    fun tarifTitleUz(role: String?, plan: String?): String {
        if (isOwnerOrAdminUnlimited(role, plan)) {
            return "Owner Ultimate · ∞ Cheksiz"
        }
        return when (plan?.trim()?.lowercase()) {
            "oila" -> "Oila tarifi · 5 qurilma"
            "pro", "yearly_pro" -> "Pro tarifi · 1 qurilma"
            else -> "Bepul tarif (Himoya faol emas)"
        }
    }
}

@Serializable
data class PairedSession(
    val deviceId: String,
    val chatId: Long,
    val deviceName: String,
    val username: String? = null,
    val fullName: String? = null,
    val role: String? = null,
    val plan: String? = null,
    val paidUntil: String? = null,
    val isSubscriptionExpired: Boolean = false,
    val protectionEnabled: Boolean = true
) {
    val isOwnerUnlimited: Boolean
        get() = SubscriptionEvaluator.isOwnerOrAdminUnlimited(role, plan)

    val isTeamRole: Boolean
        get() = SubscriptionEvaluator.isTeamRole(role)

    val effectiveProtectionActive: Boolean
        get() = isOwnerUnlimited || (protectionEnabled && !isSubscriptionExpired)

    val tarifTitleUz: String
        get() = SubscriptionEvaluator.tarifTitleUz(role, plan)

    val isPaidPlan: Boolean
        get() = isOwnerUnlimited || plan?.lowercase() in setOf("oila", "pro", "yearly_pro")
}

sealed interface DeviceValidationResult {
    data object Valid : DeviceValidationResult
    data class Kicked(val reason: String) : DeviceValidationResult
    data class NetworkError(val message: String) : DeviceValidationResult
}

data class FullScanProgress(
    val totalCount: Int,
    val completedCount: Int,
    val currentTargetName: String,
    val threatCount: Int
)

data class FullScanSummary(
    val filesScanned: Int,
    val appsScanned: Int,
    val totalFound: Int,
    val threatCount: Int
)

data class HeuristicReport(
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val dangerousPermissionsUz: List<String>,
    val threatLabel: String? = null
)

data class ApkMetadata(
    val packageName: String?,
    val appLabel: String,
    val fileSha256: String,
    val certSha256: String?,
    val allCertSha256: List<String> = emptyList(),
    val installerPackage: String? = null,
    val requestedPermissions: List<String> = emptyList()
) {
    val isFromGooglePlay: Boolean
        get() = installerPackage == "com.android.vending"
}

/**
 * Unified 7-day cached result from external web threat-intelligence APIs
 * (VirusTotal API v3 + MalwareBazaar abuse.ch).
 */
@Serializable
data class CachedThreatIntelEntry(
    val sha256: String,
    val verdict: String, // "malware" | "suspicious" | "harmless" | "unknown"
    val score: Int = 0,
    val trustBonus: Int = 0,
    val maliciousCount: Int = 0,
    val suspiciousCount: Int = 0,
    val harmlessCount: Int = 0,
    val totalEngines: Int = 0,
    val reason: String? = null,
    val source: String = "none", // "virustotal" | "malwarebazaar" | "none"
    val cachedAtEpochMs: Long = 0L
)

sealed interface WebThreatIntelOutcome {
    data class Malware(
        val sha256: String,
        val score: Int,
        val maliciousCount: Int,
        val suspiciousCount: Int,
        val totalEngines: Int,
        val reason: String,
        val source: String
    ) : WebThreatIntelOutcome

    data class Suspicious(
        val sha256: String,
        val score: Int,
        val maliciousCount: Int,
        val suspiciousCount: Int,
        val totalEngines: Int,
        val reason: String,
        val source: String
    ) : WebThreatIntelOutcome

    data class Harmless(
        val sha256: String,
        val harmlessCount: Int,
        val totalEngines: Int,
        val trustBonus: Int = -30,
        val source: String = "virustotal"
    ) : WebThreatIntelOutcome

    data class Unknown(val sha256: String, val reason: String? = null) : WebThreatIntelOutcome
}

sealed interface VirusTotalOutcome {
    data class Analyzed(
        val sha256: String,
        val malicious: Int,
        val suspicious: Int,
        val harmless: Int,
        val undetected: Int,
        val totalEngines: Int,
        val threatLabel: String?,
        val riskLevel: RiskLevel
    ) : VirusTotalOutcome {
        val status: String
            get() = when (riskLevel) {
                RiskLevel.HIGH -> "malicious"
                RiskLevel.MEDIUM, RiskLevel.LOW -> "suspicious"
                RiskLevel.SAFE -> "safe"
                RiskLevel.UNKNOWN -> "unknown"
            }
    }

    data class NotFound(val sha256: String) : VirusTotalOutcome
    data class RateLimited(val sha256: String) : VirusTotalOutcome
    data class Error(val sha256: String, val message: String) : VirusTotalOutcome
}

data class SubscriptionCheckResult(
    val isExpired: Boolean,
    val isOwnerUnlimited: Boolean,
    val paidUntil: String?,
    val role: String?,
    val plan: String?,
    val updatedFromRemote: Boolean
)
