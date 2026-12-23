package uz.shielduz.guard.data

import android.os.Build
import android.util.Log
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import uz.shielduz.guard.data.local.ScanHistoryStore
import uz.shielduz.guard.data.local.SecureStorage
import uz.shielduz.guard.data.model.AppSettingsRecord
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.data.model.PairedSession
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.data.model.ScanInsertPayload
import uz.shielduz.guard.data.model.SubscriptionCheckResult
import uz.shielduz.guard.data.model.SubscriptionEvaluator
import uz.shielduz.guard.data.remote.SupabaseRepository
import uz.shielduz.guard.data.remote.WebThreatIntelClient

class ShieldRepository(
    val secureStorage: SecureStorage,
    val scanHistoryStore: ScanHistoryStore,
    val supabase: SupabaseRepository,
    val threatIntel: WebThreatIntelClient
) {
    val scanHistory: StateFlow<List<ScanHistoryRecord>> = scanHistoryStore.records

    private val _appSettings = MutableStateFlow(secureStorage.getAppSettings())
    val appSettings: StateFlow<AppSettingsRecord?> = _appSettings.asStateFlow()

    private val _deviceKickedEvent = MutableSharedFlow<String>(extraBufferCapacity = 1)
    val deviceKickedEvent: SharedFlow<String> = _deviceKickedEvent.asSharedFlow()

    val hasMissingConfig: Boolean
        get() = !supabase.isConfigured || !threatIntel.isConfigured

    fun getCurrentSession(): PairedSession? = secureStorage.getSession()

    fun getPendingKickedNotice(): String? = secureStorage.getKickedNotice()

    fun clearKickedNotice() = secureStorage.setKickedNotice(null)

    fun isMaintenanceBlockedForSession(session: PairedSession?): Boolean {
        val maintenanceMode = _appSettings.value?.maintenanceMode == true
        return SubscriptionEvaluator.isMaintenanceBlocked(session?.role, maintenanceMode)
    }

    suspend fun refreshAppSettings(): Result<AppSettingsRecord> {
        val result = supabase.fetchAppSettings()
        result.onSuccess { settings ->
            secureStorage.saveAppSettings(settings)
            _appSettings.value = settings
        }.onFailure { ex ->
            Log.w(TAG, "Unable to refresh app_settings (using cached value)", ex)
        }
        return result
    }

    suspend fun pairWithCode(code: String): Result<PairedSession> {
        val result = supabase.pairDevice(code)
        return result.map { device ->
            val modelName = device.deviceName?.takeIf { it.isNotBlank() } ?: Build.MODEL.orEmpty()
            secureStorage.saveSession(
                deviceId = device.id,
                chatId = device.userId,
                deviceName = modelName
            )
            // Fetch live user plan/role/expiry & app_settings immediately after pairing
            refreshAppSettings()
            checkSubscription(forceRemote = true)
            secureStorage.getSession() ?: PairedSession(
                deviceId = device.id,
                chatId = device.userId,
                deviceName = modelName
            )
        }
    }

    /**
     * Strictly verifies that this device still exists and has `status == 'connected'` in Supabase.
     * Immediately clears local pairing state and emits a kick event if removed via "Chiqarish".
     */
    suspend fun validateDeviceRemote(): DeviceValidationResult {
        val session = secureStorage.getSession()
            ?: return DeviceValidationResult.Kicked("Qurilma ulanmagan")

        val result = supabase.validateDevice(session.deviceId)
        if (result is DeviceValidationResult.Kicked) {
            Log.w(TAG, "Device kicked remotely: ${result.reason}")
            secureStorage.setKickedNotice(KICKED_MESSAGE_UZ)
            secureStorage.clearSession(keepKickedNotice = true)
            scanHistoryStore.clear()
            _deviceKickedEvent.tryEmit(KICKED_MESSAGE_UZ)
        }
        return result
    }

    suspend fun checkSubscription(forceRemote: Boolean = false): SubscriptionCheckResult {
        val session = secureStorage.getSession()
            ?: return SubscriptionCheckResult(
                isExpired = true,
                isOwnerUnlimited = false,
                paidUntil = null,
                role = null,
                plan = null,
                updatedFromRemote = false
            )

        val nowMs = System.currentTimeMillis()
        val lastChecked = secureStorage.getLastSubscriptionCheckMs()
        val isDue = forceRemote || (nowMs - lastChecked) >= SUBSCRIPTION_CHECK_INTERVAL_MS

        if (!isDue) {
            val isOwner = SubscriptionEvaluator.isOwnerOrAdminUnlimited(session.role, session.plan)
            val isActive = SubscriptionEvaluator.isSubscriptionActive(
                role = session.role,
                plan = session.plan,
                paidUntil = session.paidUntil
            )
            return SubscriptionCheckResult(
                isExpired = !isActive,
                isOwnerUnlimited = isOwner,
                paidUntil = session.paidUntil,
                role = session.role,
                plan = session.plan,
                updatedFromRemote = false
            )
        }

        val remote = supabase.fetchUserByChatId(session.chatId)
        return remote.fold(
            onSuccess = { user ->
                val effectiveExpiry = user.effectiveExpiry
                val isOwner = SubscriptionEvaluator.isOwnerOrAdminUnlimited(user.role, user.plan)
                val isActive = SubscriptionEvaluator.isSubscriptionActive(
                    role = user.role,
                    plan = user.plan,
                    paidUntil = effectiveExpiry
                )
                secureStorage.updateUserState(
                    user = user,
                    isExpired = !isActive,
                    checkedAtEpochMs = nowMs
                )
                supabase.touchLastSeen(session.deviceId)
                SubscriptionCheckResult(
                    isExpired = !isActive,
                    isOwnerUnlimited = isOwner,
                    paidUntil = effectiveExpiry,
                    role = user.role,
                    plan = user.plan,
                    updatedFromRemote = true
                )
            },
            onFailure = { ex ->
                Log.w(TAG, "Failed fetching user by chat_id=${session.chatId}", ex)
                val isOwner = SubscriptionEvaluator.isOwnerOrAdminUnlimited(session.role, session.plan)
                val fallbackActive = if (session.role != null || session.plan != null) {
                    SubscriptionEvaluator.isSubscriptionActive(
                        role = session.role,
                        plan = session.plan,
                        paidUntil = session.paidUntil
                    )
                } else {
                    !session.isSubscriptionExpired
                }
                SubscriptionCheckResult(
                    isExpired = !fallbackActive,
                    isOwnerUnlimited = isOwner,
                    paidUntil = session.paidUntil,
                    role = session.role,
                    plan = session.plan,
                    updatedFromRemote = false
                )
            }
        )
    }

    suspend fun syncScanHistory() {
        val session = secureStorage.getSession() ?: return
        supabase.fetchRecentScans(session.chatId)
            .onSuccess { remoteRecords ->
                scanHistoryStore.mergeRemote(remoteRecords)
            }
            .onFailure { ex ->
                Log.i(TAG, "Remote scans fetch skipped (${ex.message}); using local history")
            }
    }

    suspend fun recordScan(insert: ScanInsertPayload): ScanHistoryRecord {
        val localRecord = ScanHistoryRecord(
            userId = insert.userId,
            deviceId = insert.deviceId,
            fileName = insert.fileName,
            filePath = insert.filePath,
            sha256 = insert.sha256,
            status = insert.status,
            riskLevel = insert.riskLevel,
            maliciousCount = insert.maliciousCount,
            suspiciousCount = insert.suspiciousCount,
            totalEngines = insert.totalEngines,
            threatLabel = insert.threatLabel,
            riskScore = insert.riskScore,
            dangerousPermissions = insert.dangerousPermissions,
            packageName = insert.packageName,
            scannedAt = insert.scannedAt
        )

        val remoteResult = supabase.logScanResult(insert)
        val finalRecord = remoteResult.getOrElse { ex ->
            Log.i(TAG, "Server-only scans insert unavailable (${ex.message}); stored locally")
            localRecord
        }
        scanHistoryStore.addOrUpdate(finalRecord)
        return finalRecord
    }

    suspend fun unlinkDevice() {
        val session = secureStorage.getSession()
        if (session != null) {
            supabase.unlinkDevice(session.deviceId)
        }
        secureStorage.clearSession(keepKickedNotice = false)
        scanHistoryStore.clear()
    }

    companion object {
        private const val TAG = "ShieldRepository"
        const val SUBSCRIPTION_CHECK_INTERVAL_MS = 10L * 60L * 1000L // 10 minutes
        const val KICKED_MESSAGE_UZ =
            "Ushbu qurilma ShieldUZ Mini App orqali chiqarildi. Qayta ulanish uchun yangi kod kiriting."
    }
}
