package uz.shielduz.guard.protection

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import uz.shielduz.guard.ShieldUzApp
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.util.PermissionUtils

/**
 * Fallback periodic scan executed by WorkManager every 15 minutes in case
 * the FileObserver service is killed by aggressive OEM battery savers.
 */
class FallbackScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as ShieldUzApp
        app.repository.getCurrentSession() ?: return Result.success()

        // Enforce remote device kick ("Chiqarish") immediately
        if (app.repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
            Log.i(TAG, "Device kicked remotely; stopping service and cancelling worker")
            ShieldGuardService.stop(applicationContext)
            ShieldGuardService.cancelPeriodicFallback(applicationContext)
            return Result.success()
        }

        app.repository.refreshAppSettings()
        val sub = app.repository.checkSubscription(forceRemote = false)
        if (sub.isExpired && !sub.isOwnerUnlimited) {
            Log.i(TAG, "Subscription expired; stopping guard service")
            ShieldGuardService.stop(applicationContext)
            ShieldGuardService.cancelPeriodicFallback(applicationContext)
            return Result.success()
        }

        val updatedSession = app.repository.getCurrentSession() ?: return Result.success()
        if (!updatedSession.effectiveProtectionActive) {
            return Result.success()
        }

        if (app.repository.isMaintenanceBlockedForSession(updatedSession)) {
            Log.i(TAG, "Maintenance mode active for user role; skipping cloud scan")
            return Result.success()
        }

        if (!PermissionUtils.hasStoragePermission(applicationContext)) {
            return Result.success()
        }

        val scannedCount = app.apkScanner.scanAllMonitoredDirectories(forceRescan = false)
        Log.i(TAG, "Fallback scan completed. Scanned=$scannedCount")
        return Result.success()
    }

    companion object {
        private const val TAG = "FallbackScanWorker"
    }
}
