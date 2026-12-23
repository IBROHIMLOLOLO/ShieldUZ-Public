package uz.shielduz.guard.protection

import android.content.ContentResolver
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger
import uz.shielduz.guard.data.ShieldRepository
import uz.shielduz.guard.data.model.ApkMetadata
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.data.model.FullScanProgress
import uz.shielduz.guard.data.model.FullScanSummary
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.data.model.ScanInsertPayload
import uz.shielduz.guard.data.model.WebThreatIntelOutcome
import uz.shielduz.guard.util.DateTimeUtils
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * 3-layer APK & app malware scanner (zero false positives on official apps):
 *
 * - Layer 1 (TrustedSigners): Exact (package_name + cert_sha256) match -> SAFE (0), skip APIs.
 *   Trusted package_name with mismatched cert_sha256 -> MALWARE (100), "Fake / tampered app...".
 * - Layer 2 (WebThreatIntelClient): External VirusTotal API v3 + MalwareBazaar abuse.ch lookup
 *   with 7-day local hash cache (NO Supabase malware tables).
 * - Layer 3 (LocalThreatAnalyzer): Rebalanced weighted permissions, banking-trojan combos,
 *   Play Store (-20) vs sideloaded (+15), VT harmless bonus (-30).
 */
class ApkScanner(
    private val context: Context,
    private val repository: ShieldRepository
) {
    private val inFlightPaths = ConcurrentHashMap.newKeySet<String>()
    private val scanMutex = Mutex()
    private val activeScans = AtomicInteger(0)

    private val _isScanningApk = MutableStateFlow(false)
    val isScanningApk: StateFlow<Boolean> = _isScanningApk.asStateFlow()

    private val _scanningTargetName = MutableStateFlow<String?>(null)
    val scanningTargetName: StateFlow<String?> = _scanningTargetName.asStateFlow()

    private inline fun <T> withScanningFlag(targetName: String, block: () -> T): T {
        activeScans.incrementAndGet()
        _isScanningApk.value = true
        _scanningTargetName.value = targetName
        return try {
            block()
        } finally {
            if (activeScans.decrementAndGet() <= 0) {
                activeScans.set(0)
                _isScanningApk.value = false
                _scanningTargetName.value = null
            }
        }
    }

    suspend fun scanFile(
        file: File,
        forceRescan: Boolean = false,
        skipStabilityWait: Boolean = false,
        allowDuringMaintenance: Boolean = false
    ): ScanHistoryRecord? {
        val absolutePath = file.absolutePath
        if (!ApkHashUtils.isScannableFile(file.name)) return null
        if (!inFlightPaths.add(absolutePath)) return null

        return try {
            if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                return null
            }

            val session = repository.getCurrentSession() ?: return null
            if (!session.effectiveProtectionActive) return null

            withScanningFlag(file.name) {
                if (!skipStabilityWait) {
                    val isStable = ApkHashUtils.awaitStableFile(file)
                    if (!isStable) return@withScanningFlag null
                } else if (!file.exists() || !file.canRead()) {
                    return@withScanningFlag null
                }

                val sha256 = ApkHashUtils.computeSha256(file) ?: return@withScanningFlag null
                if (!forceRescan && repository.scanHistoryStore.wasRecentlyScanned(sha256, absolutePath)) {
                    return@withScanningFlag null
                }

                val metadata = ApkMetadataExtractor.extractFromApkFile(context, file, sha256)
                // Hard self-protection: never flag or scan ShieldUZ Guard itself
                if (SelfProtectionGuard.isSelfProtected(metadata?.packageName, context.packageName)) {
                    return@withScanningFlag null
                }
                val cloudAllowed = allowDuringMaintenance || !repository.isMaintenanceBlockedForSession(session)

                evaluateTarget(
                    sessionChatId = session.chatId,
                    deviceId = session.deviceId,
                    displayName = file.name,
                    filePath = absolutePath,
                    sha256 = sha256,
                    fileForInspection = file,
                    metadata = metadata,
                    packageName = metadata?.packageName,
                    allowCloudLookup = cloudAllowed
                )
            }
        } catch (ex: Exception) {
            Log.e(TAG, "Failed scanning file: ${file.name}", ex)
            null
        } finally {
            inFlightPaths.remove(absolutePath)
        }
    }

    suspend fun scanInstalledPackage(
        packageName: String,
        forceRescan: Boolean = false
    ): ScanHistoryRecord? = withContext(Dispatchers.IO) {
        if (SelfProtectionGuard.isSelfProtected(packageName, context.packageName)) return@withContext null
        val key = "pkg:$packageName"
        if (!inFlightPaths.add(key)) return@withContext null

        try {
            if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                return@withContext null
            }
            val session = repository.getCurrentSession() ?: return@withContext null
            if (!session.effectiveProtectionActive) return@withContext null

            withScanningFlag(packageName) {
                val pm = context.packageManager
                val appInfo = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getApplicationInfo(packageName, 0)
                    }
                }.getOrNull() ?: return@withScanningFlag null

                val sourceApk = appInfo.sourceDir?.let(::File)?.takeIf { it.exists() && it.canRead() }
                val sha256 = sourceApk?.let { ApkHashUtils.computeSha256(it) }.orEmpty()

                if (!forceRescan && sha256.isNotBlank() &&
                    repository.scanHistoryStore.wasRecentlyScanned(sha256, sourceApk?.absolutePath ?: key)
                ) {
                    return@withScanningFlag null
                }

                val metadata = ApkMetadataExtractor.extractFromInstalledPackage(context, packageName, sha256)
                val appLabel = metadata?.appLabel ?: runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(packageName)
                val cloudAllowed = !repository.isMaintenanceBlockedForSession(session) && sha256.isNotBlank()

                evaluateTarget(
                    sessionChatId = session.chatId,
                    deviceId = session.deviceId,
                    displayName = "$appLabel ($packageName)",
                    filePath = sourceApk?.absolutePath ?: key,
                    sha256 = sha256,
                    fileForInspection = sourceApk,
                    metadata = metadata,
                    packageName = packageName,
                    allowCloudLookup = cloudAllowed
                )
            }
        } catch (ex: Exception) {
            Log.e(TAG, "Failed scanning package: $packageName", ex)
            null
        } finally {
            inFlightPaths.remove(key)
        }
    }

    suspend fun scanPickedApk(
        uri: Uri,
        displayName: String,
        contentResolver: ContentResolver
    ): ScanHistoryRecord? = withContext(Dispatchers.IO) {
        if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
            return@withContext null
        }

        val session = repository.getCurrentSession() ?: return@withContext null
        if (!session.effectiveProtectionActive) return@withContext null

        val safeName = displayName.ifBlank { "tanlangan.apk" }
        val tempFile = File(
            context.cacheDir,
            "scan_${System.currentTimeMillis()}_${safeName.replace(Regex("[^a-zA-Z0-9._-]"), "_")}"
        )
        return@withContext withScanningFlag(safeName) {
            try {
                val copied = runCatching {
                    contentResolver.openInputStream(uri)?.use { input ->
                        tempFile.outputStream().use { output -> input.copyTo(output) }
                    } != null
                }.getOrDefault(false)

                if (!copied || !tempFile.exists()) return@withScanningFlag null
                val sha256 = ApkHashUtils.computeSha256(tempFile) ?: return@withScanningFlag null
                val metadata = ApkMetadataExtractor.extractFromApkFile(context, tempFile, sha256)
                if (SelfProtectionGuard.isSelfProtected(metadata?.packageName, context.packageName)) {
                    return@withScanningFlag null
                }
                val cloudAllowed = !repository.isMaintenanceBlockedForSession(session)

                evaluateTarget(
                    sessionChatId = session.chatId,
                    deviceId = session.deviceId,
                    displayName = safeName,
                    filePath = uri.toString(),
                    sha256 = sha256,
                    fileForInspection = tempFile,
                    metadata = metadata,
                    packageName = metadata?.packageName,
                    allowCloudLookup = cloudAllowed
                )
            } finally {
                runCatching { if (tempFile.exists()) tempFile.delete() }
            }
        }
    }

    suspend fun runFullDeviceScan(
        onProgress: (FullScanProgress) -> Unit = {}
    ): FullScanSummary = withContext(Dispatchers.IO) {
        if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
            return@withContext FullScanSummary(0, 0, 0, 0)
        }

        val files = MonitoredDirectories.findScannableFiles(includeAll = true)
        val userApps = getUserInstalledPackages()
        val total = files.size + userApps.size

        var completed = 0
        var filesScanned = 0
        var appsScanned = 0
        var threatCount = 0

        onProgress(FullScanProgress(total, 0, "Fayllar va ilovalar ro‘yxatlanmoqda...", 0))

        for (file in files) {
            onProgress(FullScanProgress(total, completed, file.name, threatCount))
            val result = scanFile(file = file, forceRescan = true, skipStabilityWait = true)
            if (result != null) {
                filesScanned++
                if (result.isThreat) threatCount++
            }
            completed++
            onProgress(FullScanProgress(total, completed, file.name, threatCount))
        }

        val pm = context.packageManager
        for (appInfo in userApps) {
            val pkgName = appInfo.packageName
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkgName)
            onProgress(FullScanProgress(total, completed, label, threatCount))
            val result = scanInstalledPackage(pkgName, forceRescan = true)
            if (result != null) {
                appsScanned++
                if (result.isThreat) threatCount++
            }
            completed++
            onProgress(FullScanProgress(total, completed, label, threatCount))
        }

        FullScanSummary(
            filesScanned = filesScanned,
            appsScanned = appsScanned,
            totalFound = total,
            threatCount = threatCount
        )
    }

    suspend fun scanAllMonitoredDirectories(
        forceRescan: Boolean = false,
        includeAll: Boolean = false
    ): Int {
        if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) return 0
        val candidates = MonitoredDirectories.findScannableFiles(includeAll = includeAll)
        var scannedCount = 0
        for (file in candidates) {
            val result = scanFile(file, forceRescan = forceRescan, skipStabilityWait = includeAll)
            if (result != null) scannedCount++
        }
        return scannedCount
    }

    private fun getUserInstalledPackages(): List<ApplicationInfo> {
        val pm = context.packageManager
        val installed = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
        }.getOrDefault(emptyList())

        return installed.filter { appInfo ->
            !SelfProtectionGuard.isSelfProtected(appInfo.packageName, context.packageName) &&
                (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0
        }.sortedBy { it.packageName }
    }

    private suspend fun evaluateTarget(
        sessionChatId: Long,
        deviceId: String,
        displayName: String,
        filePath: String,
        sha256: String,
        fileForInspection: File?,
        metadata: ApkMetadata?,
        packageName: String?,
        allowCloudLookup: Boolean
    ): ScanHistoryRecord {
        // Offline EICAR test signature check (only for raw files/archives, not installed packages)
        if (fileForInspection != null && packageName == null && LocalThreatAnalyzer.isEicarFile(fileForInspection)) {
            return saveAndAlert(
                ScanInsertPayload(
                    userId = sessionChatId,
                    deviceId = deviceId,
                    fileName = displayName,
                    filePath = filePath,
                    sha256 = sha256,
                    status = "malicious",
                    riskLevel = RiskLevel.HIGH.wireValue,
                    maliciousCount = 1,
                    suspiciousCount = 0,
                    totalEngines = 1,
                    threatLabel = LocalThreatAnalyzer.EICAR_THREAT_LABEL,
                    riskScore = 100,
                    dangerousPermissions = listOf("Standart antivirus test signaturasi (EICAR)"),
                    packageName = null,
                    scannedAt = DateTimeUtils.nowIsoUtc()
                )
            )
        }

        // LAYER 1: Built-in local trusted signers (exact cert match => SAFE, tampered => MALWARE)
        if (metadata != null) {
            when (val signerCheck = TrustedSigners.verify(metadata.packageName, metadata.allCertSha256)) {
                is TrustedSignerCheck.Verified -> {
                    return saveAndAlert(
                        ScanInsertPayload(
                            userId = sessionChatId,
                            deviceId = deviceId,
                            fileName = displayName,
                            filePath = filePath,
                            sha256 = sha256,
                            status = "safe",
                            riskLevel = RiskLevel.SAFE.wireValue,
                            maliciousCount = 0,
                            suspiciousCount = 0,
                            totalEngines = 0,
                            threatLabel = "Rasmiy tasdiqlangan (${signerCheck.appName})",
                            riskScore = 0,
                            dangerousPermissions = emptyList(),
                            packageName = packageName,
                            scannedAt = DateTimeUtils.nowIsoUtc()
                        )
                    )
                }
                is TrustedSignerCheck.ModOrTampered -> {
                    return saveAndAlert(
                        ScanInsertPayload(
                            userId = sessionChatId,
                            deviceId = deviceId,
                            fileName = displayName,
                            filePath = filePath,
                            sha256 = sha256,
                            status = "mod_or_tampered",
                            riskLevel = RiskLevel.HIGH.wireValue,
                            maliciousCount = 1,
                            suspiciousCount = 0,
                            totalEngines = 1,
                            threatLabel = signerCheck.reason,
                            riskScore = 100,
                            dangerousPermissions = emptyList(),
                            packageName = packageName,
                            scannedAt = DateTimeUtils.nowIsoUtc()
                        )
                    )
                }
                TrustedSignerCheck.Unknown -> Unit
            }
        }

        // LAYER 2: External web threat-intelligence APIs (VirusTotal + MalwareBazaar) + 7-day cache
        var intelMalicious = 0
        var intelSuspicious = 0
        var intelTotal = 0
        var intelReason: String? = null
        var intelScore = 0
        var trustBonus = 0
        var cloudConfirmedMalware = false
        var cloudConfirmedSuspicious = false

        if (allowCloudLookup && sha256.isNotBlank() && repository.threatIntel.isConfigured) {
            val outcome = scanMutex.withLock {
                repository.threatIntel.lookupBySha256(sha256)
            }
            when (outcome) {
                is WebThreatIntelOutcome.Malware -> {
                    cloudConfirmedMalware = true
                    intelMalicious = outcome.maliciousCount
                    intelSuspicious = outcome.suspiciousCount
                    intelTotal = outcome.totalEngines
                    intelReason = outcome.reason
                    intelScore = outcome.score
                }
                is WebThreatIntelOutcome.Suspicious -> {
                    cloudConfirmedSuspicious = true
                    intelMalicious = outcome.maliciousCount
                    intelSuspicious = outcome.suspiciousCount
                    intelTotal = outcome.totalEngines
                    intelReason = outcome.reason
                    intelScore = outcome.score
                }
                is WebThreatIntelOutcome.Harmless -> {
                    intelTotal = outcome.totalEngines
                    trustBonus = outcome.trustBonus // -30
                }
                is WebThreatIntelOutcome.Unknown -> Unit
            }
        }

        // LAYER 3: Rebalanced weighted permission & combo risk scoring
        val heuristic = metadata?.let {
            LocalThreatAnalyzer.analyzePermissions(
                requestedPermissions = it.requestedPermissions,
                isFromGooglePlay = it.isFromGooglePlay,
                externalTrustBonus = trustBonus
            )
        }

        val finalScore: Int
        val finalRisk: RiskLevel
        val finalLabel: String?

        when {
            cloudConfirmedMalware -> {
                finalScore = maxOf(intelScore, heuristic?.riskScore ?: 0).coerceIn(95, 100)
                finalRisk = RiskLevel.HIGH
                finalLabel = intelReason
            }
            cloudConfirmedSuspicious -> {
                finalScore = maxOf(intelScore, heuristic?.riskScore ?: 0).coerceIn(55, 100)
                finalRisk = if (finalScore >= 70) RiskLevel.HIGH else RiskLevel.MEDIUM
                finalLabel = intelReason ?: heuristic?.threatLabel
            }
            heuristic != null -> {
                finalScore = heuristic.riskScore
                finalRisk = heuristic.riskLevel
                finalLabel = heuristic.threatLabel
            }
            else -> {
                finalScore = 0
                finalRisk = RiskLevel.UNKNOWN
                finalLabel = null
            }
        }

        val finalStatus = when (finalRisk) {
            RiskLevel.HIGH -> "malicious"
            RiskLevel.MEDIUM, RiskLevel.LOW -> "suspicious"
            RiskLevel.SAFE -> "safe"
            RiskLevel.UNKNOWN -> "unknown"
        }

        return saveAndAlert(
            ScanInsertPayload(
                userId = sessionChatId,
                deviceId = deviceId,
                fileName = displayName,
                filePath = filePath,
                sha256 = sha256,
                status = finalStatus,
                riskLevel = finalRisk.wireValue,
                maliciousCount = intelMalicious,
                suspiciousCount = intelSuspicious,
                totalEngines = intelTotal,
                threatLabel = finalLabel,
                riskScore = finalScore,
                dangerousPermissions = heuristic?.dangerousPermissionsUz.orEmpty(),
                packageName = packageName,
                scannedAt = DateTimeUtils.nowIsoUtc()
            )
        )
    }

    private suspend fun saveAndAlert(payload: ScanInsertPayload): ScanHistoryRecord {
        val saved = repository.recordScan(payload)
        if (saved.isThreat) {
            ShieldNotificationManager.showThreatAlert(context, saved)
        }
        return saved
    }

    companion object {
        private const val TAG = "ApkScanner"
    }
}
