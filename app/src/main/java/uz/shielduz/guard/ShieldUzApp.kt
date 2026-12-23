package uz.shielduz.guard

import android.app.Application
import uz.shielduz.guard.data.ShieldRepository
import uz.shielduz.guard.data.local.ScanHistoryStore
import uz.shielduz.guard.data.local.SecureStorage
import uz.shielduz.guard.data.local.ThreatIntelCache
import uz.shielduz.guard.data.remote.SupabaseRepository
import uz.shielduz.guard.data.remote.WebThreatIntelClient
import uz.shielduz.guard.protection.ApkScanner
import uz.shielduz.guard.protection.ShieldNotificationManager

class ShieldUzApp : Application() {

    lateinit var repository: ShieldRepository
        private set

    lateinit var apkScanner: ApkScanner
        private set

    override fun onCreate() {
        super.onCreate()
        ShieldNotificationManager.ensureChannels(this)

        val secureStorage = SecureStorage(this)
        val scanHistoryStore = ScanHistoryStore(this)
        val threatIntelCache = ThreatIntelCache(this)
        val supabaseRepository = SupabaseRepository()
        val webThreatIntelClient = WebThreatIntelClient(cache = threatIntelCache)

        repository = ShieldRepository(
            secureStorage = secureStorage,
            scanHistoryStore = scanHistoryStore,
            supabase = supabaseRepository,
            threatIntel = webThreatIntelClient
        )
        apkScanner = ApkScanner(
            context = this,
            repository = repository
        )
    }
}
