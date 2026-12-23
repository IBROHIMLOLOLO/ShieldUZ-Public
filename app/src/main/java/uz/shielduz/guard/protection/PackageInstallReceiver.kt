package uz.shielduz.guard.protection

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import uz.shielduz.guard.ShieldUzApp

/**
 * Automatically scans every newly installed or updated app right after installation.
 */
class PackageInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) {
            return
        }

        val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        // Hard guard: never trigger install-scan or disable flow for ShieldUZ Guard itself
        if (SelfProtectionGuard.isSelfProtected(packageName, context.packageName)) return

        val app = context.applicationContext as? ShieldUzApp ?: return
        val session = app.repository.getCurrentSession() ?: return
        if (!session.effectiveProtectionActive) return

        val pendingResult = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                Log.i(TAG, "Scanning newly installed/updated package: $packageName")
                app.apkScanner.scanInstalledPackage(packageName, forceRescan = true)
            } catch (ex: Exception) {
                Log.e(TAG, "Failed scanning package $packageName", ex)
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private const val TAG = "PackageInstallReceiver"
    }
}
