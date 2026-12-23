package uz.shielduz.guard.protection

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import uz.shielduz.guard.data.model.HeuristicReport
import uz.shielduz.guard.data.model.RiskLevel
import java.io.File
import java.util.zip.ZipInputStream

/**
 * Offline EICAR signature check + Layer 3 rebalanced permission & combo risk scorer.
 *
 * Weights (clamped to 0..100):
 * - Common permissions (+2 each, capped at +12 total)
 * - Elevated permissions (+10 each)
 * - High-risk permissions: RECEIVE_SMS/READ_SMS (+25), BIND_ACCESSIBILITY_SERVICE (+35),
 *   BIND_DEVICE_ADMIN (+30), READ_CALL_LOG/PROCESS_OUTGOING_CALLS (+15)
 * - Critical malware combos:
 *   - BIND_ACCESSIBILITY_SERVICE + (READ_SMS|RECEIVE_SMS) + INTERNET (+50)
 *   - SYSTEM_ALERT_WINDOW + (READ_SMS|RECEIVE_SMS) (+35)
 *   - BIND_DEVICE_ADMIN + INTERNET (+25)
 * - Install source adjustment:
 *   - Google Play (com.android.vending) with NO critical combo -> -20
 *   - Sideloaded with heuristic score >= 25 -> +15
 * - External VirusTotal harmless bonus (malicious==0 && harmless>=10) -> -30
 * - Thresholds: 0..39 SAFE | 40..69 SUSPICIOUS | 70..100 MALWARE
 */
object LocalThreatAnalyzer {

    const val EICAR_SIGNATURE =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"
    const val EICAR_THREAT_LABEL = "Test virusi (EICAR)"

    private const val MAX_RAW_INSPECT_BYTES = 256 * 1024
    private const val MAX_ZIP_ENTRIES = 60
    private const val MAX_ZIP_ENTRY_BYTES = 512 * 1024

    private val COMMON_PERMISSIONS = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.BLUETOOTH",
        "android.permission.VIBRATE"
    )

    private val ELEVATED_PERMISSIONS = mapOf(
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Boshqa ilovalarni o‘rnatish huquqi",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Boshqa ilovalar ustidan oyna chiqarish",
        "android.permission.QUERY_ALL_PACKAGES" to "O‘rnatilgan barcha ilovalarni ko‘rish"
    )

    fun containsEicarSignature(content: String): Boolean {
        return content.contains(EICAR_SIGNATURE)
    }

    fun isEicarFile(file: File): Boolean {
        if (!file.exists() || !file.isFile || !file.canRead()) return false
        return runCatching {
            val length = file.length()
            if (length in 1L..MAX_RAW_INSPECT_BYTES.toLong()) {
                val rawText = file.inputStream().use { input ->
                    val buffer = ByteArray(length.toInt())
                    val read = input.read(buffer)
                    if (read > 0) String(buffer, 0, read, Charsets.ISO_8859_1) else ""
                }
                if (containsEicarSignature(rawText)) return@runCatching true
            }

            val lowerName = file.name.lowercase()
            if (lowerName.endsWith(".zip") || lowerName.endsWith(".xapk") || lowerName.endsWith(".apkm")) {
                file.inputStream().use { raw ->
                    ZipInputStream(raw).use { zip ->
                        var entryCount = 0
                        while (entryCount < MAX_ZIP_ENTRIES) {
                            val entry = zip.nextEntry ?: break
                            entryCount++
                            if (!entry.isDirectory) {
                                val out = ByteArray(MAX_ZIP_ENTRY_BYTES)
                                var totalRead = 0
                                while (totalRead < MAX_ZIP_ENTRY_BYTES) {
                                    val r = zip.read(out, totalRead, MAX_ZIP_ENTRY_BYTES - totalRead)
                                    if (r <= 0) break
                                    totalRead += r
                                }
                                val entryText = if (totalRead > 0) {
                                    String(out, 0, totalRead, Charsets.ISO_8859_1)
                                } else ""
                                if (containsEicarSignature(entryText)) {
                                    return@runCatching true
                                }
                            }
                            zip.closeEntry()
                        }
                    }
                }
            }
            false
        }.getOrDefault(false)
    }

    fun analyzeApkFile(context: Context, file: File): HeuristicReport? {
        if (!file.exists() || !file.name.endsWith(".apk", ignoreCase = true)) return null
        val pm = context.packageManager
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    file.absolutePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(file.absolutePath, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return null

        return analyzePackageInfo(pkgInfo, isFromGooglePlay = false)
    }

    fun analyzeInstalledPackage(
        context: Context,
        packageName: String,
        isFromGooglePlay: Boolean = false
    ): HeuristicReport? {
        val pm = context.packageManager
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return null

        return analyzePackageInfo(pkgInfo, isFromGooglePlay = isFromGooglePlay)
    }

    fun analyzePackageInfo(
        packageInfo: PackageInfo,
        isFromGooglePlay: Boolean = false,
        externalTrustBonus: Int = 0
    ): HeuristicReport {
        val permissions = packageInfo.requestedPermissions?.toList().orEmpty()
        return analyzePermissions(
            requestedPermissions = permissions,
            isFromGooglePlay = isFromGooglePlay,
            externalTrustBonus = externalTrustBonus
        )
    }

    /**
     * Pure Kotlin weighted permission & banking-trojan combo scorer (unit-testable).
     */
    fun analyzePermissions(
        requestedPermissions: List<String>,
        isFromGooglePlay: Boolean = false,
        externalTrustBonus: Int = 0
    ): HeuristicReport {
        val perms = requestedPermissions.toSet()
        val findings = LinkedHashSet<String>()
        var score = 0
        var primaryLabel: String? = null
        var hasCriticalCombo = false

        // 1. Common permissions (+2 each, capped at +12 total)
        val commonCount = perms.count { it in COMMON_PERMISSIONS }
        score += (commonCount * 2).coerceAtMost(12)

        // 2. Elevated permissions (+10 each)
        for ((perm, labelUz) in ELEVATED_PERMISSIONS) {
            if (perm in perms) {
                score += 10
                findings.add(labelUz)
            }
        }

        // 3. High-risk individual permissions
        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in perms
        val hasDeviceAdmin = "android.permission.BIND_DEVICE_ADMIN" in perms
        val hasReceiveSms = "android.permission.RECEIVE_SMS" in perms
        val hasReadSms = "android.permission.READ_SMS" in perms
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
        val hasInternet = "android.permission.INTERNET" in perms
        val hasCallLog = "android.permission.READ_CALL_LOG" in perms
        val hasOutgoingCalls = "android.permission.PROCESS_OUTGOING_CALLS" in perms

        if (hasReceiveSms) {
            score += 25
            findings.add("Kiruvchi SMS xabarlarni ushlash")
        }
        if (hasReadSms) {
            score += 25
            findings.add("SMS xabarlarni yashirin o‘qish")
        }
        if (hasAccessibility) {
            score += 35
            findings.add("Ekranni boshqarish (Accessibility)")
        }
        if (hasDeviceAdmin) {
            score += 30
            findings.add("Qurilma admini huquqi (o‘chirishni bloklash)")
        }
        if (hasCallLog) {
            score += 15
            findings.add("Qo‘ng‘iroqlar tarixini o‘qish")
        }
        if (hasOutgoingCalls) {
            score += 15
            findings.add("Chiquvchi qo‘ng‘iroqlarni nazorat qilish")
        }

        // 4. Critical malware combinations
        val hasAnySms = hasReadSms || hasReceiveSms
        if (hasAccessibility && hasAnySms && hasInternet) {
            score += 50
            hasCriticalCombo = true
            primaryLabel = "Banking trojan / OTP stealer"
            findings.add("Bank troyani belgisi (Accessibility + SMS + Internet)")
        }
        if (hasOverlay && hasAnySms) {
            score += 35
            hasCriticalCombo = true
            if (primaryLabel == null) primaryLabel = "Overlay + SMS theft"
            findings.add("Overlay va SMS o‘g‘irlash kombinatsiyasi")
        }
        if (hasDeviceAdmin && hasInternet) {
            score += 25
            hasCriticalCombo = true
            if (primaryLabel == null) primaryLabel = "Anti-uninstall persistence"
            findings.add("O‘chirishni bloklovchi administrator + Internet")
        }

        // 5. Install source adjustment
        if (isFromGooglePlay && !hasCriticalCombo) {
            score -= 20
        } else if (!isFromGooglePlay && score >= 25) {
            score += 15
        }

        // 6. VirusTotal harmless trust bonus (-30 when malicious == 0 && harmless >= 10)
        if (externalTrustBonus != 0) {
            score += externalTrustBonus
        }

        val finalScore = score.coerceIn(0, 100)
        val riskLevel = when {
            finalScore >= 70 -> RiskLevel.HIGH // MALWARE
            finalScore >= 40 -> RiskLevel.MEDIUM // SUSPICIOUS
            else -> RiskLevel.SAFE // 0..39 SAFE
        }

        return HeuristicReport(
            riskScore = finalScore,
            riskLevel = riskLevel,
            dangerousPermissionsUz = findings.toList(),
            threatLabel = if (riskLevel != RiskLevel.SAFE) primaryLabel else null
        )
    }
}
