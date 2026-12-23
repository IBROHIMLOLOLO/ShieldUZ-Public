package uz.shielduz.guard.protection

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import uz.shielduz.guard.ShieldUzApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }

        val app = context.applicationContext as? ShieldUzApp ?: return
        val session = app.repository.getCurrentSession() ?: return
        if (session.effectiveProtectionActive) {
            ShieldGuardService.start(context.applicationContext)
            ShieldGuardService.schedulePeriodicFallback(context.applicationContext)
        }
    }
}
