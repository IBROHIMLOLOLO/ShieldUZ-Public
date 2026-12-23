package uz.shielduz.guard.data.local

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.util.Log
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uz.shielduz.guard.data.model.AppSettingsRecord
import uz.shielduz.guard.data.model.PairedSession
import uz.shielduz.guard.data.model.SubscriptionEvaluator
import uz.shielduz.guard.data.model.UserRecord

class SecureStorage(context: Context) {

    private val appContext = context.applicationContext
    private val json = Json { ignoreUnknownKeys = true }

    private val prefs: SharedPreferences by lazy {
        createEncryptedPrefs(appContext)
    }

    private fun createEncryptedPrefs(context: Context): SharedPreferences {
        return try {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()

            EncryptedSharedPreferences.create(
                context,
                PREFS_FILE_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (ex: Exception) {
            Log.w(TAG, "EncryptedSharedPreferences recreate fallback triggered", ex)
            runCatching { context.deleteSharedPreferences(PREFS_FILE_NAME) }
            runCatching {
                val masterKey = MasterKey.Builder(context)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
                EncryptedSharedPreferences.create(
                    context,
                    PREFS_FILE_NAME,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            }.getOrElse {
                Log.e(TAG, "Falling back to private SharedPreferences", it)
                context.getSharedPreferences("${PREFS_FILE_NAME}_fallback", Context.MODE_PRIVATE)
            }
        }
    }

    fun getSession(): PairedSession? {
        val deviceId = prefs.getString(KEY_DEVICE_ID, null)?.takeIf { it.isNotBlank() } ?: return null
        if (!prefs.contains(KEY_CHAT_ID)) return null
        val chatId = runCatching { prefs.getLong(KEY_CHAT_ID, 0L) }.getOrNull() ?: return null
        if (chatId == 0L) return null

        val deviceName = prefs.getString(KEY_DEVICE_NAME, null)?.takeIf { it.isNotBlank() }
            ?: Build.MODEL.orEmpty()
        val username = prefs.getString(KEY_USERNAME, null)?.takeIf { it.isNotBlank() }
        val fullName = prefs.getString(KEY_FULL_NAME, null)?.takeIf { it.isNotBlank() }
        val role = prefs.getString(KEY_ROLE, null)?.takeIf { it.isNotBlank() }
        val plan = prefs.getString(KEY_PLAN, null)?.takeIf { it.isNotBlank() }
        val paidUntil = prefs.getString(KEY_PAID_UNTIL, null)?.takeIf { it.isNotBlank() }
        val isOwnerUnlimited = SubscriptionEvaluator.isOwnerOrAdminUnlimited(role, plan)
        val isExpired = if (isOwnerUnlimited) false else prefs.getBoolean(KEY_SUB_EXPIRED, false)
        val protectionEnabled = if (isOwnerUnlimited) true else prefs.getBoolean(KEY_PROTECTION_ENABLED, true)

        return PairedSession(
            deviceId = deviceId,
            chatId = chatId,
            deviceName = deviceName,
            username = username,
            fullName = fullName,
            role = role,
            plan = plan,
            paidUntil = paidUntil,
            isSubscriptionExpired = isExpired,
            protectionEnabled = protectionEnabled
        )
    }

    fun saveSession(deviceId: String, chatId: Long, deviceName: String) {
        prefs.edit()
            .remove(LEGACY_KEY_USER_ID)
            .remove(KEY_KICKED_NOTICE)
            .putString(KEY_DEVICE_ID, deviceId)
            .putLong(KEY_CHAT_ID, chatId)
            .putString(KEY_DEVICE_NAME, deviceName)
            .putBoolean(KEY_PROTECTION_ENABLED, true)
            .putBoolean(KEY_SUB_EXPIRED, false)
            .apply()
    }

    fun updateUserState(
        user: UserRecord,
        isExpired: Boolean,
        checkedAtEpochMs: Long
    ) {
        val isOwnerUnlimited = SubscriptionEvaluator.isOwnerOrAdminUnlimited(user.role, user.plan)
        val effectiveExpiry = user.effectiveExpiry
        val editor = prefs.edit()
            .putString(KEY_USERNAME, user.username)
            .putString(KEY_FULL_NAME, user.fullName)
            .putString(KEY_ROLE, user.role)
            .putString(KEY_PLAN, user.plan)
            .putString(KEY_PAID_UNTIL, effectiveExpiry)
            .putBoolean(KEY_SUB_EXPIRED, if (isOwnerUnlimited) false else isExpired)
            .putLong(KEY_SUB_CHECKED_AT, checkedAtEpochMs)

        when {
            isOwnerUnlimited -> editor.putBoolean(KEY_PROTECTION_ENABLED, true)
            isExpired -> editor.putBoolean(KEY_PROTECTION_ENABLED, false)
        }
        editor.apply()
    }

    fun getLastSubscriptionCheckMs(): Long = prefs.getLong(KEY_SUB_CHECKED_AT, 0L)

    fun saveAppSettings(settings: AppSettingsRecord) {
        runCatching {
            val encoded = json.encodeToString(settings)
            prefs.edit()
                .putString(KEY_APP_SETTINGS_JSON, encoded)
                .apply()
        }
    }

    fun getAppSettings(): AppSettingsRecord? {
        val raw = prefs.getString(KEY_APP_SETTINGS_JSON, null)?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { json.decodeFromString<AppSettingsRecord>(raw) }.getOrNull()
    }

    fun setProtectionEnabled(enabled: Boolean) {
        val session = getSession()
        if (session?.isOwnerUnlimited == true) {
            prefs.edit().putBoolean(KEY_PROTECTION_ENABLED, true).apply()
            return
        }
        prefs.edit().putBoolean(KEY_PROTECTION_ENABLED, enabled).apply()
    }

    fun setKickedNotice(message: String?) {
        val editor = prefs.edit()
        if (message.isNullOrBlank()) {
            editor.remove(KEY_KICKED_NOTICE)
        } else {
            editor.putString(KEY_KICKED_NOTICE, message)
        }
        editor.apply()
    }

    fun getKickedNotice(): String? = prefs.getString(KEY_KICKED_NOTICE, null)?.takeIf { it.isNotBlank() }

    fun clearSession(keepKickedNotice: Boolean = false) {
        val editor = prefs.edit()
            .remove(LEGACY_KEY_USER_ID)
            .remove(KEY_DEVICE_ID)
            .remove(KEY_CHAT_ID)
            .remove(KEY_DEVICE_NAME)
            .remove(KEY_USERNAME)
            .remove(KEY_FULL_NAME)
            .remove(KEY_ROLE)
            .remove(KEY_PLAN)
            .remove(KEY_PAID_UNTIL)
            .remove(KEY_SUB_EXPIRED)
            .remove(KEY_SUB_CHECKED_AT)
            .remove(KEY_PROTECTION_ENABLED)
        if (!keepKickedNotice) {
            editor.remove(KEY_KICKED_NOTICE)
        }
        editor.apply()
    }

    companion object {
        private const val TAG = "SecureStorage"
        private const val PREFS_FILE_NAME = "shielduz_secure_prefs"
        private const val LEGACY_KEY_USER_ID = "user_id"
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_CHAT_ID = "chat_id"
        private const val KEY_DEVICE_NAME = "device_name"
        private const val KEY_USERNAME = "username"
        private const val KEY_FULL_NAME = "full_name"
        private const val KEY_ROLE = "role"
        private const val KEY_PLAN = "plan"
        private const val KEY_PAID_UNTIL = "paid_until"
        private const val KEY_SUB_EXPIRED = "sub_expired"
        private const val KEY_SUB_CHECKED_AT = "sub_checked_at"
        private const val KEY_PROTECTION_ENABLED = "protection_enabled"
        private const val KEY_APP_SETTINGS_JSON = "app_settings_json"
        private const val KEY_KICKED_NOTICE = "kicked_notice"
    }
}
