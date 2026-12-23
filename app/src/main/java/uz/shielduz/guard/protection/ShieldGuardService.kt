package uz.shielduz.guard.protection

import android.app.DownloadManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.FileObserver
import android.os.IBinder
import android.util.Log
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import uz.shielduz.guard.ShieldUzApp
import uz.shielduz.guard.data.model.DeviceValidationResult
import uz.shielduz.guard.util.PermissionUtils
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class ShieldGuardService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val observers = mutableListOf<FileObserver>()
    private val watchedPaths = mutableSetOf<String>()
    private val knownFileSignatures = ConcurrentHashMap<String, String>()
    private var baselineInitialized = false

    private var watchdogJob: Job? = null
    private var pollerJob: Job? = null
    private var scanningObserverJob: Job? = null
    private var dynamicInstallReceiver: PackageInstallReceiver? = null
    private var downloadCompleteReceiver: BroadcastReceiver? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ShieldNotificationManager.ensureChannels(this)
        registerDynamicInstallReceiver()
        registerDownloadCompleteReceiver()
        observeScanningState()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startAsForeground()

        if (intent?.action == ACTION_STOP) {
            stopSelfCleanly()
            return START_NOT_STICKY
        }

        val app = application as ShieldUzApp
        val session = app.repository.getCurrentSession()
        if (session == null || !session.effectiveProtectionActive) {
            stopSelfCleanly()
            return START_NOT_STICKY
        }

        attachObservers()
        startDirectoryDiffPoller()
        schedulePeriodicFallback(this)

        serviceScope.launch {
            if (app.repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                cancelPeriodicFallback(this@ShieldGuardService)
                stopSelfCleanly()
                return@launch
            }
            app.repository.refreshAppSettings()
            val subResult = app.repository.checkSubscription(forceRemote = false)
            if (subResult.isExpired && !subResult.isOwnerUnlimited) {
                Log.i(TAG, "Subscription expired — pausing ShieldGuardService")
                cancelPeriodicFallback(this@ShieldGuardService)
                stopSelfCleanly()
                return@launch
            }
            if (PermissionUtils.hasStoragePermission(this@ShieldGuardService)) {
                app.apkScanner.scanAllMonitoredDirectories(forceRescan = false)
            }
        }

        startDeviceHeartbeatWatchdog()

        return START_STICKY
    }

    private fun startAsForeground() {
        val notification = ShieldNotificationManager.buildGuardNotification(this)
        val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            ShieldNotificationManager.GUARD_NOTIFICATION_ID,
            notification,
            serviceType
        )
    }

    private fun registerDynamicInstallReceiver() {
        if (dynamicInstallReceiver != null) return
        val receiver = PackageInstallReceiver()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                filter,
                ContextCompat.RECEIVER_EXPORTED
            )
            dynamicInstallReceiver = receiver
        }.onFailure { ex ->
            Log.w(TAG, "Failed registering dynamic install receiver", ex)
        }
    }

    private fun registerDownloadCompleteReceiver() {
        if (downloadCompleteReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != DownloadManager.ACTION_DOWNLOAD_COMPLETE) return
                // Never stop/disable ShieldGuardService on download complete — verify asynchronously!
                serviceScope.launch {
                    val app = application as ShieldUzApp
                    if (PermissionUtils.hasStoragePermission(this@ShieldGuardService)) {
                        app.apkScanner.scanAllMonitoredDirectories(forceRescan = false, includeAll = false)
                    }
                }
            }
        }
        val filter = IntentFilter(DownloadManager.ACTION_DOWNLOAD_COMPLETE)
        runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                filter,
                ContextCompat.RECEIVER_EXPORTED
            )
            downloadCompleteReceiver = receiver
        }.onFailure { ex ->
            Log.w(TAG, "Failed registering download complete receiver", ex)
        }
    }

    private fun unregisterDownloadCompleteReceiver() {
        val receiver = downloadCompleteReceiver ?: return
        runCatching { unregisterReceiver(receiver) }
        downloadCompleteReceiver = null
    }

    private fun observeScanningState() {
        if (scanningObserverJob?.isActive == true) return
        val app = application as ShieldUzApp
        scanningObserverJob = serviceScope.launch {
            app.apkScanner.isScanningApk.collect { isScanning ->
                ShieldNotificationManager.updateGuardNotification(
                    context = this@ShieldGuardService,
                    isScanningApk = isScanning,
                    scanningTarget = app.apkScanner.scanningTargetName.value
                )
            }
        }
    }

    private fun unregisterDynamicInstallReceiver() {
        val receiver = dynamicInstallReceiver ?: return
        runCatching { unregisterReceiver(receiver) }
        dynamicInstallReceiver = null
    }

    private fun attachObservers() {
        if (!PermissionUtils.hasStoragePermission(this)) {
            Log.w(TAG, "Storage permission not granted yet; waiting for permission grant")
            return
        }

        val mask = FileObserver.CREATE or
            FileObserver.CLOSE_WRITE or
            FileObserver.MOVED_TO or
            FileObserver.MODIFY

        val existingDirs = MonitoredDirectories.getExistingDirectories()

        for (dir in existingDirs) {
            if (!watchedPaths.add(dir.absolutePath)) continue
            val observer = createCompatObserver(dir, mask) { _, fileName ->
                if (fileName == null || !ApkHashUtils.isScannableFile(fileName)) return@createCompatObserver
                val targetFile = File(dir, fileName)
                triggerScan(targetFile)
            }
            runCatching {
                observer.startWatching()
                observers.add(observer)
                Log.i(TAG, "Watching directory: ${dir.absolutePath}")
            }.onFailure { ex ->
                watchedPaths.remove(dir.absolutePath)
                Log.w(TAG, "Failed watching ${dir.absolutePath}", ex)
            }
        }
    }

    /**
     * Lightweight 5-second directory diff poller catching files dropped on FUSE / LDPlayer
     * where FileObserver events are occasionally skipped by the OS.
     */
    private fun startDirectoryDiffPoller() {
        if (pollerJob?.isActive == true) return
        pollerJob = serviceScope.launch {
            while (isActive) {
                if (PermissionUtils.hasStoragePermission(this@ShieldGuardService)) {
                    val files = MonitoredDirectories.findScannableFiles(includeAll = true)
                    val currentPaths = HashSet<String>(files.size)

                    for (file in files) {
                        val path = file.absolutePath
                        currentPaths.add(path)
                        val sig = "${file.length()}:${file.lastModified()}"
                        val prev = knownFileSignatures.put(path, sig)
                        if (baselineInitialized && prev != sig) {
                            Log.i(TAG, "Diff poller detected new/changed file: ${file.name}")
                            triggerScan(file, forceRescan = (prev != null))
                        }
                    }

                    // Prune deleted files from snapshot
                    knownFileSignatures.keys.removeAll { it !in currentPaths }
                    baselineInitialized = true
                    attachObservers()
                }
                delay(DIR_POLL_INTERVAL_MS)
            }
        }
    }

    private fun triggerScan(targetFile: File, forceRescan: Boolean = false) {
        serviceScope.launch {
            val app = application as ShieldUzApp
            if (app.repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                cancelPeriodicFallback(this@ShieldGuardService)
                stopSelfCleanly()
                return@launch
            }
            val subCheck = app.repository.checkSubscription(forceRemote = false)
            if (subCheck.isExpired && !subCheck.isOwnerUnlimited) {
                cancelPeriodicFallback(this@ShieldGuardService)
                stopSelfCleanly()
                return@launch
            }
            app.apkScanner.scanFile(targetFile, forceRescan = forceRescan)
        }
    }

    private fun createCompatObserver(
        directory: File,
        mask: Int,
        onEvent: (event: Int, path: String?) -> Unit
    ): FileObserver {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            object : FileObserver(directory, mask) {
                override fun onEvent(event: Int, path: String?) = onEvent(event, path)
            }
        } else {
            @Suppress("DEPRECATION")
            object : FileObserver(directory.absolutePath, mask) {
                override fun onEvent(event: Int, path: String?) = onEvent(event, path)
            }
        }
    }

    /**
     * Validates remote device status every 60 seconds so a "Chiqarish" kick from the
     * Mini App stops foreground protection promptly even while the app UI is closed.
     */
    private fun startDeviceHeartbeatWatchdog() {
        if (watchdogJob?.isActive == true) return
        watchdogJob = serviceScope.launch {
            var tick = 0
            while (isActive) {
                delay(DEVICE_HEARTBEAT_INTERVAL_MS)
                tick++
                val app = application as ShieldUzApp
                if (app.repository.validateDeviceRemote() is DeviceValidationResult.Kicked) {
                    Log.i(TAG, "Remote device kicked — stopping ShieldGuardService immediately")
                    cancelPeriodicFallback(this@ShieldGuardService)
                    stopSelfCleanly()
                    break
                }

                val session = app.repository.getCurrentSession()
                if (session == null || !session.effectiveProtectionActive) {
                    stopSelfCleanly()
                    break
                }

                if (tick % SUBSCRIPTION_CHECK_EVERY_TICKS == 0) {
                    app.repository.refreshAppSettings()
                    val sub = app.repository.checkSubscription(forceRemote = true)
                    if (sub.isExpired && !sub.isOwnerUnlimited) {
                        cancelPeriodicFallback(this@ShieldGuardService)
                        stopSelfCleanly()
                        break
                    }
                }
            }
        }
    }

    private fun detachObservers() {
        observers.forEach { observer ->
            runCatching { observer.stopWatching() }
        }
        observers.clear()
        watchedPaths.clear()
    }

    private fun stopSelfCleanly() {
        pollerJob?.cancel()
        watchdogJob?.cancel()
        scanningObserverJob?.cancel()
        detachObservers()
        unregisterDynamicInstallReceiver()
        unregisterDownloadCompleteReceiver()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        pollerJob?.cancel()
        watchdogJob?.cancel()
        scanningObserverJob?.cancel()
        detachObservers()
        unregisterDynamicInstallReceiver()
        unregisterDownloadCompleteReceiver()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "ShieldGuardService"
        private const val ACTION_STOP = "uz.shielduz.guard.action.STOP"
        private const val PERIODIC_WORK_NAME = "shielduz_fallback_scan"
        private const val DIR_POLL_INTERVAL_MS = 5_000L // 5 seconds fallback poller
        private const val DEVICE_HEARTBEAT_INTERVAL_MS = 60_000L // 60 seconds
        private const val SUBSCRIPTION_CHECK_EVERY_TICKS = 10 // every 10 minutes

        fun start(context: Context) {
            val intent = Intent(context, ShieldGuardService::class.java)
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }.onFailure { ex ->
                Log.w(TAG, "Unable to start foreground service; scheduling fallback worker", ex)
                schedulePeriodicFallback(context)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, ShieldGuardService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching {
                context.stopService(intent)
            }
        }

        fun schedulePeriodicFallback(context: Context) {
            val workRequest = PeriodicWorkRequestBuilder<FallbackScanWorker>(15, TimeUnit.MINUTES)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                workRequest
            )
        }

        fun cancelPeriodicFallback(context: Context) {
            WorkManager.getInstance(context.applicationContext)
                .cancelUniqueWork(PERIODIC_WORK_NAME)
        }
    }
}
