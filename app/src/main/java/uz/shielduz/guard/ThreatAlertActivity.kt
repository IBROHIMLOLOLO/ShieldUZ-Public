package uz.shielduz.guard

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.protection.SelfProtectionGuard
import uz.shielduz.guard.ui.components.ObsidianCard
import uz.shielduz.guard.ui.components.SecondaryOutlineButton
import uz.shielduz.guard.ui.theme.DangerAccent
import uz.shielduz.guard.ui.theme.DangerBorder
import uz.shielduz.guard.ui.theme.DangerSurface
import uz.shielduz.guard.ui.theme.ObsidianBackground
import uz.shielduz.guard.ui.theme.ObsidianBorder
import uz.shielduz.guard.ui.theme.ObsidianSurface
import uz.shielduz.guard.ui.theme.ShieldUZTheme
import uz.shielduz.guard.ui.theme.TextMuted
import uz.shielduz.guard.ui.theme.TextPrimary
import uz.shielduz.guard.ui.theme.TextSecondary
import java.io.File

class ThreatAlertActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableShowOnLockScreen()
        enableEdgeToEdge()

        val fileName = intent.getStringExtra(EXTRA_FILE_NAME).orEmpty().ifBlank { "Noma’lum fayl" }
        val filePath = intent.getStringExtra(EXTRA_FILE_PATH).orEmpty()
        val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        // Hard guard: ShieldUZ Guard can never show a destructive threat/uninstall screen for itself
        if (SelfProtectionGuard.isSelfProtected(packageName, this.packageName)) {
            finish()
            return
        }
        val sha256 = intent.getStringExtra(EXTRA_SHA256).orEmpty()
        val riskWire = intent.getStringExtra(EXTRA_RISK_LEVEL).orEmpty()
        val threatLabel = intent.getStringExtra(EXTRA_THREAT_LABEL)
        val riskScore = intent.getIntExtra(EXTRA_RISK_SCORE, 0)
        val maliciousCount = intent.getIntExtra(EXTRA_MALICIOUS_COUNT, 0)
        val totalEngines = intent.getIntExtra(EXTRA_TOTAL_ENGINES, 0)
        val dangerousPerms = intent.getStringArrayListExtra(EXTRA_DANGEROUS_PERMS)?.toList().orEmpty()
        val risk = RiskLevel.fromWire(riskWire, maliciousCount = maliciousCount)

        val isInstalledApp = packageName.isNotBlank()
        val canDeleteFile = !isInstalledApp &&
            filePath.isNotBlank() &&
            !filePath.startsWith("content://") &&
            File(filePath).exists()

        setContent {
            ShieldUZTheme {
                ThreatAlertScreen(
                    fileName = fileName,
                    risk = risk,
                    riskScore = riskScore,
                    threatLabel = threatLabel,
                    maliciousCount = maliciousCount,
                    totalEngines = totalEngines,
                    dangerousPermissions = dangerousPerms,
                    sha256 = sha256,
                    isInstalledApp = isInstalledApp,
                    canDeleteFile = canDeleteFile,
                    onRemoveThreat = {
                        if (isInstalledApp) {
                            if (SelfProtectionGuard.isSelfProtected(packageName, this.packageName)) {
                                return@ThreatAlertScreen
                            }
                            val uninstallIntent = Intent(Intent.ACTION_DELETE).apply {
                                data = Uri.parse("package:$packageName")
                            }
                            runCatching { startActivity(uninstallIntent) }
                            finish()
                        } else if (canDeleteFile) {
                            val deleted = runCatching {
                                val file = File(filePath)
                                !file.exists() || file.delete()
                            }.getOrDefault(false)

                            if (deleted) {
                                (application as ShieldUzApp).repository.scanHistoryStore.removeByPath(filePath)
                                Toast.makeText(this, "Xavfli fayl o‘chirildi", Toast.LENGTH_SHORT).show()
                                finish()
                            } else {
                                Toast.makeText(this, "Faylni o‘chirib bo‘lmadi", Toast.LENGTH_SHORT).show()
                            }
                        }
                    },
                    onDismiss = { finish() }
                )
            }
        }
    }

    private fun enableShowOnLockScreen() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
            val keyguardManager = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            keyguardManager?.requestDismissKeyguard(this, null)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                    WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
            )
        }
    }

    companion object {
        private const val EXTRA_FILE_NAME = "extra_file_name"
        private const val EXTRA_FILE_PATH = "extra_file_path"
        private const val EXTRA_PACKAGE_NAME = "extra_package_name"
        private const val EXTRA_SHA256 = "extra_sha256"
        private const val EXTRA_RISK_LEVEL = "extra_risk_level"
        private const val EXTRA_RISK_SCORE = "extra_risk_score"
        private const val EXTRA_THREAT_LABEL = "extra_threat_label"
        private const val EXTRA_MALICIOUS_COUNT = "extra_malicious_count"
        private const val EXTRA_TOTAL_ENGINES = "extra_total_engines"
        private const val EXTRA_DANGEROUS_PERMS = "extra_dangerous_perms"

        fun createIntent(context: Context, record: ScanHistoryRecord): Intent {
            return Intent(context, ThreatAlertActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_FILE_NAME, record.fileName)
                putExtra(EXTRA_FILE_PATH, record.filePath)
                putExtra(EXTRA_PACKAGE_NAME, record.packageName.orEmpty())
                putExtra(EXTRA_SHA256, record.sha256)
                putExtra(EXTRA_RISK_LEVEL, record.risk.wireValue)
                putExtra(EXTRA_RISK_SCORE, record.riskScore)
                putExtra(EXTRA_THREAT_LABEL, record.threatLabel)
                putExtra(EXTRA_MALICIOUS_COUNT, record.maliciousCount)
                putExtra(EXTRA_TOTAL_ENGINES, record.totalEngines)
                putStringArrayListExtra(EXTRA_DANGEROUS_PERMS, ArrayList(record.dangerousPermissions))
            }
        }
    }
}

@Composable
private fun ThreatAlertScreen(
    fileName: String,
    risk: RiskLevel,
    riskScore: Int,
    threatLabel: String?,
    maliciousCount: Int,
    totalEngines: Int,
    dangerousPermissions: List<String>,
    sha256: String,
    isInstalledApp: Boolean,
    canDeleteFile: Boolean,
    onRemoveThreat: () -> Unit,
    onDismiss: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBackground)
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                modifier = Modifier
                    .size(72.dp)
                    .clip(CircleShape)
                    .background(DangerSurface)
                    .border(1.5.dp, DangerBorder, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = DangerAccent,
                    modifier = Modifier.size(36.dp)
                )
            }

            Spacer(modifier = Modifier.height(20.dp))

            Text(
                text = "DIQQAT! Xavfli APK aniqlandi — O‘RNATMANG!",
                style = MaterialTheme.typography.headlineMedium.copy(
                    color = DangerAccent,
                    textAlign = TextAlign.Center,
                    fontWeight = FontWeight.Bold
                )
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = "Ushbu fayl yoki ilova zararli belgilarga ega. Uni darhol o‘chirishingizni tavsiya qilamiz.",
                style = MaterialTheme.typography.bodyLarge.copy(
                    color = TextSecondary,
                    textAlign = TextAlign.Center
                )
            )

            Spacer(modifier = Modifier.height(20.dp))

            ObsidianCard(borderColor = DangerBorder) {
                Text(text = "Fayl / ilova nomi", style = MaterialTheme.typography.labelSmall)
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = fileName,
                    style = MaterialTheme.typography.titleMedium.copy(color = TextPrimary)
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(text = "Xavf darajasi", style = MaterialTheme.typography.labelSmall)
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = buildString {
                        append(risk.labelUz)
                        if (riskScore > 0) append(" • Ball: $riskScore/100")
                        if (totalEngines > 0) append(" • $maliciousCount/$totalEngines dvijok")
                        if (!threatLabel.isNullOrBlank()) append("\n$threatLabel")
                    },
                    style = MaterialTheme.typography.bodyMedium.copy(color = DangerAccent)
                )

                if (dangerousPermissions.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = "Aniqlangan xavfli ruxsatlar", style = MaterialTheme.typography.labelSmall)
                    Spacer(modifier = Modifier.height(6.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        dangerousPermissions.forEach { perm ->
                            Text(
                                text = "• $perm",
                                style = MaterialTheme.typography.bodyMedium.copy(color = TextPrimary)
                            )
                        }
                    }
                }

                if (sha256.isNotBlank()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(ObsidianSurface)
                            .border(1.dp, ObsidianBorder, RoundedCornerShape(8.dp))
                            .padding(10.dp)
                    ) {
                        Text(
                            text = "SHA-256: $sha256",
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                color = TextMuted
                            )
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (isInstalledApp || canDeleteFile) {
                Button(
                    onClick = onRemoveThreat,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = DangerAccent,
                        contentColor = TextPrimary
                    )
                ) {
                    Text(
                        text = if (isInstalledApp) "Ilovani o‘chirish" else "Faylni o‘chirish",
                        style = MaterialTheme.typography.labelLarge.copy(color = TextPrimary)
                    )
                }
            }

            SecondaryOutlineButton(
                text = "Yopish",
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth()
            )
        }
    }
}
