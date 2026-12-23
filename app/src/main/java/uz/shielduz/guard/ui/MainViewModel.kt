package uz.shielduz.guard.ui

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import uz.shielduz.guard.ShieldUzApp
import uz.shielduz.guard.data.model.AppSettingsRecord
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.data.model.FullScanProgress
import uz.shielduz.guard.data.model.FullScanSummary
import uz.shielduz.guard.data.model.PairedSession
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.data.model.SubscriptionEvaluator
import uz.shielduz.guard.protection.ShieldGuardService
import uz.shielduz.guard.util.PermissionStatus
import uz.shielduz.guard.util.PermissionUtils
import java.io.File

data class MainUiState(
    val session: PairedSession? = null,
    val appSettings: AppSettingsRecord? = null,
    val pairingCode: String = "",
    val isPairing: Boolean = false,
    val pairingError: String? = null,
    val kickedNotice: String? = null,
    val isRefreshing: Boolean = false,
    val isManualScanning: Boolean = false,
    val isScanningApk: Boolean = false,
    val scanningTargetName: String? = null,
    val scanProgress: FullScanProgress? = null,
    val fullScanSummary: FullScanSummary? = null,
    val lastScanStatusMessage: String? = null,
    val latestPickedResult: ScanHistoryRecord? = null,
    val hasMissingConfig: Boolean = false,
    val permissionStatus: PermissionStatus = PermissionStatus(
        hasNotifications = true,
        hasStorageAccess = true,
        hasOverlayPermission = true,
        hasFullScreenIntent = true,
        isBatteryUnrestricted = true
    ),
    val recentScans: List<ScanHistoryRecord> = emptyList(),
    val totalScannedCount: Int = 0,
    val threatCount: Int = 0,
    val isUnlinking: Boolean = false
) {
    val isPaired: Boolean get() = session != null

    val isOwnerUnlimited: Boolean
        get() = session?.isOwnerUnlimited == true

    val isMaintenanceBlocked: Boolean
        get() = SubscriptionEvaluator.isMaintenanceBlocked(
            role = session?.role,
            maintenanceMode = appSettings?.maintenanceMode == true
        )

    val isProtectionActive: Boolean
        get() = session?.effectiveProtectionActive == true
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as ShieldUzApp
    private val repository = app.repository
    private var deviceWatchJob: Job? = null

    private val _mutableState = MutableStateFlow(
        MainUiState(
            session = repository.getCurrentSession(),
            kickedNotice = repository.getPendingKickedNotice(),
            appSettings = repository.appSettings.value,
            hasMissingConfig = repository.hasMissingConfig,
            permissionStatus = PermissionUtils.checkStatus(application)
        )
    )

    val uiState: StateFlow<MainUiState> = combine(
        _mutableState,
        repository.scanHistory,
        repository.appSettings,
        app.apkScanner.isScanningApk,
        app.apkScanner.scanningTargetName
    ) { state, records, settings, isScanning, targetName ->
        state.copy(
            appSettings = settings,
            recentScans = records,
            totalScannedCount = records.size,
            threatCount = records.count { it.isThreat },
            isScanningApk = isScanning,
            scanningTargetName = targetName
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = _mutableState.value
    )

    private val _transientMessage = MutableStateFlow<String?>(null)
    val transientMessage: StateFlow<String?> = _transientMessage.asStateFlow()

    init {
        viewModelScope.launch {
            repository.deviceKickedEvent.collect { message ->
                handleLocalKick(message)
            }
        }
        viewModelScope.launch {
            repository.refreshAppSettings()
        }
        if (repository.getCurrentSession() != null) {
            refreshAll(forceSubscriptionCheck = true)
            startDeviceWatchLoop()
        }
    }

    private fun startDeviceWatchLoop() {
        deviceWatchJob?.cancel()
        deviceWatchJob = viewModelScope.launch {
            while (isActive) {
                delay(DEVICE_CHECK_INTERVAL_MS)
                val session = repository.getCurrentSession() ?: break
                val check = repository.validateDeviceRemote()
                if (check is DeviceValidationResult.Kicked) {
                    break
                }
                if (session.role == null || session.plan == null) {
                    refreshAll(forceSubscriptionCheck = true)
                }
            }
        }
    }

    private fun stopDeviceWatchLoop() {
        deviceWatchJob?.cancel()
        deviceWatchJob = null
    }

    private fun handleLocalKick(message: String) {
        stopDeviceWatchLoop()
        ShieldGuardService.stop(app)
        ShieldGuardService.cancelPeriodicFallback(app)
        _mutableState.update {
            MainUiState(
                session = null,
                kickedNotice = message,
                appSettings = repository.appSettings.value,
                hasMissingConfig = repository.hasMissingConfig,
                permissionStatus = PermissionUtils.checkStatus(app)
            )
        }
    }

    fun onPairingCodeChanged(raw: String) {
        val digitsOnly = raw.filter(Char::isDigit).take(6)
        _mutableState.update {
            it.copy(
                pairingCode = digitsOnly,
                pairingError = null
            )
        }
    }

    fun submitPairing() {
        val code = _mutableState.value.pairingCode
        if (code.length != 6) {
            _mutableState.update { it.copy(pairingError = "6 xonali raqamli kodni to‘liq kiriting") }
            return
        }

        viewModelScope.launch {
            _mutableState.update { it.copy(isPairing = true, pairingError = null) }
            val result = repository.pairWithCode(code)
            result.fold(
                onSuccess = { session ->
                    repository.clearKickedNotice()
                    _mutableState.update {
                        it.copy(
                            session = session,
                            pairingCode = "",
                            isPairing = false,
                            pairingError = null,
                            kickedNotice = null,
                            permissionStatus = PermissionUtils.checkStatus(app)
                        )
                    }
                    syncServiceWithState(session)
                    repository.syncScanHistory()
                    startDeviceWatchLoop()
                },
                onFailure = { error ->
                    _mutableState.update {
                        it.copy(
                            isPairing = false,
                            pairingError = error.message ?: "Ulanishda xatolik yuz berdi"
                        )
                    }
                }
            )
        }
    }

    fun refreshPermissions() {
        val status = PermissionUtils.checkStatus(app)
        _mutableState.update { it.copy(permissionStatus = status) }
        val session = repository.getCurrentSession()
        if (session != null && status.hasStorageAccess && session.effectiveProtectionActive) {
            ShieldGuardService.start(app)
        }
    }

    fun refreshAll(forceSubscriptionCheck: Boolean = false) {
        if (repository.getCurrentSession() == null) return
        viewModelScope.launch {
            _mutableState.update {
                it.copy(
                    isRefreshing = true,
                    permissionStatus = PermissionUtils.checkStatus(app)
                )
            }

            if (repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                _mutableState.update { it.copy(isRefreshing = false) }
                return@launch
            }

            repository.refreshAppSettings()
            val subCheck = repository.checkSubscription(forceRemote = forceSubscriptionCheck)
            val updatedSession = repository.getCurrentSession()
            _mutableState.update { it.copy(session = updatedSession) }

            if (updatedSession != null) {
                if (subCheck.isExpired && !subCheck.isOwnerUnlimited) {
                    ShieldGuardService.stop(app)
                    ShieldGuardService.cancelPeriodicFallback(app)
                } else {
                    syncServiceWithState(updatedSession)
                    repository.syncScanHistory()
                }
                startDeviceWatchLoop()
            }

            _mutableState.update { it.copy(isRefreshing = false) }
        }
    }

    fun toggleProtection(enable: Boolean) {
        val session = repository.getCurrentSession() ?: return
        if (session.isOwnerUnlimited) {
            _transientMessage.value = "Owner Ultimate obunada himoya doimo faol"
            return
        }
        if (enable && session.isSubscriptionExpired) {
            _transientMessage.value = "Obuna muddati tugagan — Mini App orqali uzaytiring"
            return
        }

        repository.secureStorage.setProtectionEnabled(enable)
        val updated = repository.getCurrentSession()
        _mutableState.update { it.copy(session = updated) }

        if (updated != null) {
            syncServiceWithState(updated)
            _transientMessage.value = if (enable) {
                "ShieldUZ himoya faollashtirildi"
            } else {
                "ShieldUZ himoya pauzaga qo‘yildi"
            }
        }
    }

    /**
     * Malwarebytes-style full device scan:
     * scans ALL downloaded scannable files AND all user-installed apps with live progress.
     */
    fun runFullScan() {
        val session = repository.getCurrentSession() ?: return
        if (!session.effectiveProtectionActive) {
            _transientMessage.value = if (session.isSubscriptionExpired) {
                "Obuna muddati tugagan — Mini App orqali uzaytiring"
            } else {
                "Avval himoyani yoqing"
            }
            return
        }
        if (_mutableState.value.isManualScanning) return

        viewModelScope.launch {
            _mutableState.update {
                it.copy(
                    isManualScanning = true,
                    fullScanSummary = null,
                    lastScanStatusMessage = null,
                    scanProgress = FullScanProgress(0, 0, "Tayyorlanmoqda...", 0)
                )
            }

            val summary = app.apkScanner.runFullDeviceScan { progress ->
                _mutableState.update { it.copy(scanProgress = progress) }
            }

            if (repository.getCurrentSession() == null) return@launch

            val msg = if (summary.threatCount > 0) {
                "DIQQAT! ${summary.threatCount} ta xavf aniqlandi (${summary.filesScanned} fayl, ${summary.appsScanned} ilova)"
            } else {
                "Qurilma toza! ${summary.filesScanned} fayl va ${summary.appsScanned} ilova tekshirildi"
            }

            _mutableState.update {
                it.copy(
                    isManualScanning = false,
                    scanProgress = null,
                    fullScanSummary = summary,
                    lastScanStatusMessage = msg
                )
            }
            _transientMessage.value = msg
        }
    }

    fun scanPickedApk(uri: Uri) {
        if (repository.getCurrentSession() == null) return
        if (_mutableState.value.isManualScanning) return

        val displayName = resolveDisplayName(uri)
        viewModelScope.launch {
            _mutableState.update {
                it.copy(
                    isManualScanning = true,
                    scanProgress = FullScanProgress(1, 0, displayName, 0),
                    lastScanStatusMessage = null
                )
            }

            val result = app.apkScanner.scanPickedApk(
                uri = uri,
                displayName = displayName,
                contentResolver = app.contentResolver
            )

            if (repository.getCurrentSession() == null) return@launch

            val msg = if (result != null) {
                "${result.fileName}: ${result.risk.labelUz}"
            } else {
                "Faylni tekshirib bo‘lmadi"
            }

            _mutableState.update {
                it.copy(
                    isManualScanning = false,
                    scanProgress = null,
                    latestPickedResult = result,
                    lastScanStatusMessage = msg
                )
            }
            _transientMessage.value = msg
        }
    }

    fun dismissPickedVerdict() {
        _mutableState.update { it.copy(latestPickedResult = null) }
    }

    private fun resolveDisplayName(uri: Uri): String {
        return runCatching {
            app.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        cursor.getString(0)?.takeIf { it.isNotBlank() }
                    } else null
                }
        }.getOrNull() ?: uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "tanlangan.apk"
    }

    fun deleteFile(record: ScanHistoryRecord) {
        if (record.filePath.isBlank()) return
        val deleted = runCatching {
            val file = File(record.filePath)
            !file.exists() || file.delete()
        }.getOrDefault(false)

        if (deleted) {
            repository.scanHistoryStore.removeByPath(record.filePath)
            _transientMessage.value = "Fayl o‘chirildi: ${record.fileName}"
        } else {
            _transientMessage.value = "Faylni o‘chirib bo‘lmadi"
        }
    }

    fun unlinkDevice() {
        if (_mutableState.value.isUnlinking) return
        viewModelScope.launch {
            _mutableState.update { it.copy(isUnlinking = true) }
            stopDeviceWatchLoop()
            ShieldGuardService.stop(app)
            ShieldGuardService.cancelPeriodicFallback(app)
            repository.unlinkDevice()
            _mutableState.update {
                MainUiState(
                    session = null,
                    appSettings = repository.appSettings.value,
                    hasMissingConfig = repository.hasMissingConfig,
                    permissionStatus = PermissionUtils.checkStatus(app)
                )
            }
        }
    }

    fun consumeMessage() {
        _transientMessage.value = null
    }

    private fun syncServiceWithState(session: PairedSession) {
        if (session.effectiveProtectionActive) {
            ShieldGuardService.start(app)
            ShieldGuardService.schedulePeriodicFallback(app)
        } else {
            ShieldGuardService.stop(app)
            ShieldGuardService.cancelPeriodicFallback(app)
        }
    }

    companion object {
        private const val DEVICE_CHECK_INTERVAL_MS = 20_000L // 20 seconds while app is open
    }
}
