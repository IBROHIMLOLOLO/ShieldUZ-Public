package uz.shielduz.guard.protection

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.provider.Settings
import android.util.Log
import androidx.core.app.NotificationCompat
import uz.shielduz.guard.MainActivity
import uz.shielduz.guard.R
import uz.shielduz.guard.ThreatAlertActivity
import uz.shielduz.guard.data.model.ScanHistoryRecord

object ShieldNotificationManager {

    private const val TAG = "ShieldNotificationMgr"
    const val CHANNEL_GUARD_ID = "shielduz_guard_service"
    const val CHANNEL_THREAT_ID = "shielduz_threat_alerts_v2"
    const val GUARD_NOTIFICATION_ID = 1001

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val guardChannel = NotificationChannel(
            CHANNEL_GUARD_ID,
            context.getString(R.string.notif_channel_guard_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.notif_channel_guard_desc)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
            setSound(null, null)
        }

        val alarmSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
        val audioAttributes = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_ALARM)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()

        val threatChannel = NotificationChannel(
            CHANNEL_THREAT_ID,
            context.getString(R.string.notif_channel_threat_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.notif_channel_threat_desc)
            enableLights(true)
            lightColor = 0xFFEF4444.toInt()
            enableVibration(true)
            vibrationPattern = longArrayOf(0, 350, 150, 350, 150, 500)
            setSound(alarmSound, audioAttributes)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setBypassDnd(true)
        }

        nm.createNotificationChannel(guardChannel)
        nm.createNotificationChannel(threatChannel)
    }

    fun buildGuardNotification(
        context: Context,
        isScanningApk: Boolean = false,
        scanningTarget: String? = null
    ): Notification {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val title = if (isScanningApk) {
            "ShieldUZ · APK tekshirilmoqda..."
        } else {
            context.getString(R.string.notif_guard_active_title)
        }
        val text = if (isScanningApk) {
            scanningTarget?.takeIf { it.isNotBlank() }?.let { "Tekshirilmoqda: $it" }
                ?: "Yuklangan APK xavfsizligi tekshirilmoqda"
        } else {
            context.getString(R.string.notif_guard_active_text)
        }

        return NotificationCompat.Builder(context, CHANNEL_GUARD_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(pendingIntent)
            .build()
    }

    fun updateGuardNotification(
        context: Context,
        isScanningApk: Boolean,
        scanningTarget: String?
    ) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(
            GUARD_NOTIFICATION_ID,
            buildGuardNotification(context, isScanningApk, scanningTarget)
        )
    }

    fun showThreatAlert(context: Context, record: ScanHistoryRecord) {
        // Hard guard: never trigger destructive threat alert for ShieldUZ Guard itself
        if (SelfProtectionGuard.isSelfProtected(record.packageName, context.packageName)) {
            return
        }
        ensureChannels(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val notificationId = 3000 + ((record.sha256.ifBlank { record.fileName }).hashCode() and 0x0FFF)
        val alertIntent = ThreatAlertActivity.createIntent(context, record)
        val requestCode = notificationId

        val fullScreenPendingIntent = PendingIntent.getActivity(
            context,
            requestCode,
            alertIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val deleteIntent = Intent(context, ThreatActionReceiver::class.java).apply {
            action = ThreatActionReceiver.ACTION_DELETE_THREAT
            putExtra(ThreatActionReceiver.EXTRA_NOTIFICATION_ID, notificationId)
            putExtra(ThreatActionReceiver.EXTRA_FILE_PATH, record.filePath)
            putExtra(ThreatActionReceiver.EXTRA_PACKAGE_NAME, record.packageName)
        }
        val deletePendingIntent = PendingIntent.getBroadcast(
            context,
            requestCode + 10000,
            deleteIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val riskText = record.risk.labelUz
        val summary = buildString {
            append("${record.fileName} • $riskText")
            if (record.totalEngines > 0) {
                append(" (${record.maliciousCount}/${record.totalEngines} dvijok)")
            } else if (!record.threatLabel.isNullOrBlank()) {
                append(" (${record.threatLabel})")
            }
        }

        val bigBody = buildString {
            append(summary)
            if (record.dangerousPermissions.isNotEmpty()) {
                append("\n\nXavfli ruxsatlar:\n• ")
                append(record.dangerousPermissions.take(4).joinToString("\n• "))
            }
        }

        val notification = NotificationCompat.Builder(context, CHANNEL_THREAT_ID)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(context.getString(R.string.notif_threat_title))
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigBody))
            .setColor(0xFFEF4444.toInt())
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setVibrate(longArrayOf(0, 350, 150, 350, 150, 500))
            .setContentIntent(fullScreenPendingIntent)
            .setFullScreenIntent(fullScreenPendingIntent, true)
            .addAction(0, "Batafsil", fullScreenPendingIntent)
            .addAction(0, "O‘chirish", deletePendingIntent)
            .build()

        nm.notify(notificationId, notification)

        // Immediately pop up ThreatAlertActivity over any screen if overlay permission is granted
        if (Settings.canDrawOverlays(context)) {
            runCatching {
                context.startActivity(alertIntent)
            }.onFailure { ex ->
                Log.w(TAG, "Direct ThreatAlertActivity launch blocked", ex)
            }
        }
    }
}
