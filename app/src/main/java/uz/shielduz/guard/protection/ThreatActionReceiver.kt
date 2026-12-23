package uz.shielduz.guard.protection

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import uz.shielduz.guard.ShieldUzApp
import java.io.File

/**
 * Handles direct notification action buttons ("O‘chirish").
 */
class ThreatActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_DELETE_THREAT) return

        val notificationId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
        val filePath = intent.getStringExtra(EXTRA_FILE_PATH).orEmpty()
        val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        if (notificationId != -1) {
            nm?.cancel(notificationId)
        }

        if (packageName.isNotBlank()) {
            // Hard guard: ShieldUZ Guard can never uninstall, quarantine, or disable itself
            if (SelfProtectionGuard.isSelfProtected(packageName, context.packageName)) {
                return
            }
            val uninstallIntent = Intent(Intent.ACTION_DELETE).apply {
                data = Uri.parse("package:$packageName")
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            runCatching { context.startActivity(uninstallIntent) }
            return
        }

        if (filePath.isNotBlank() && !filePath.startsWith("content://")) {
            val deleted = runCatching {
                val file = File(filePath)
                !file.exists() || file.delete()
            }.getOrDefault(false)

            if (deleted) {
                (context.applicationContext as? ShieldUzApp)
                    ?.repository
                    ?.scanHistoryStore
                    ?.removeByPath(filePath)
                Toast.makeText(context, "Xavfli fayl o‘chirildi", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(context, "Faylni o‘chirib bo‘lmadi", Toast.LENGTH_SHORT).show()
            }
        }
    }

    companion object {
        const val ACTION_DELETE_THREAT = "uz.shielduz.guard.action.DELETE_THREAT"
        const val EXTRA_NOTIFICATION_ID = "extra_notification_id"
        const val EXTRA_FILE_PATH = "extra_file_path"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
    }
}
