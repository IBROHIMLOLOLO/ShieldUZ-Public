package uz.shielduz.guard

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import uz.shielduz.guard.ui.MainViewModel
import uz.shielduz.guard.ui.dashboard.DashboardScreen
import uz.shielduz.guard.ui.pairing.PairingScreen
import uz.shielduz.guard.ui.theme.ObsidianBackground
import uz.shielduz.guard.ui.theme.ObsidianCard
import uz.shielduz.guard.ui.theme.ShieldUZTheme
import uz.shielduz.guard.ui.theme.TextPrimary
import uz.shielduz.guard.util.PermissionUtils

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            ShieldUZTheme {
                val state by viewModel.uiState.collectAsStateWithLifecycle()
                val transientMessage by viewModel.transientMessage.collectAsStateWithLifecycle()
                val snackbarHostState = remember { SnackbarHostState() }

                val notificationPermissionLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.RequestPermission()
                ) {
                    viewModel.refreshPermissions()
                }

                val legacyStoragePermissionLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.RequestPermission()
                ) {
                    viewModel.refreshPermissions()
                }

                val pickApkLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.OpenDocument()
                ) { uri ->
                    if (uri != null) {
                        viewModel.scanPickedApk(uri)
                    }
                }

                LaunchedEffect(transientMessage) {
                    val msg = transientMessage ?: return@LaunchedEffect
                    snackbarHostState.showSnackbar(msg)
                    viewModel.consumeMessage()
                }

                Scaffold(
                    containerColor = ObsidianBackground,
                    snackbarHost = {
                        SnackbarHost(hostState = snackbarHostState) { data ->
                            Snackbar(
                                snackbarData = data,
                                containerColor = ObsidianCard,
                                contentColor = TextPrimary
                            )
                        }
                    }
                ) { innerPadding ->
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(bottom = innerPadding.calculateBottomPadding())
                    ) {
                        if (!state.isPaired) {
                            PairingScreen(
                                state = state,
                                onCodeChanged = viewModel::onPairingCodeChanged,
                                onSubmit = viewModel::submitPairing
                            )
                        } else {
                            DashboardScreen(
                                state = state,
                                onToggleProtection = viewModel::toggleProtection,
                                onRefresh = { viewModel.refreshAll(forceSubscriptionCheck = true) },
                                onFullScan = viewModel::runFullScan,
                                onPickApkFile = {
                                    pickApkLauncher.launch(arrayOf("*/*"))
                                },
                                onDismissPickedVerdict = viewModel::dismissPickedVerdict,
                                onRequestStoragePermission = {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                        runCatching {
                                            startActivity(PermissionUtils.buildManageStorageIntent(this@MainActivity))
                                        }.onFailure {
                                            runCatching {
                                                startActivity(PermissionUtils.buildAllFilesFallbackIntent())
                                            }
                                        }
                                    } else {
                                        legacyStoragePermissionLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
                                    }
                                },
                                onRequestNotificationPermission = {
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }
                                },
                                onRequestOverlayPermission = {
                                    runCatching {
                                        startActivity(PermissionUtils.buildOverlayPermissionIntent(this@MainActivity))
                                    }
                                },
                                onRequestBatteryOptimization = {
                                    runCatching {
                                        startActivity(PermissionUtils.buildBatteryOptimizationIntent(this@MainActivity))
                                    }
                                },
                                onDeleteFile = viewModel::deleteFile,
                                onUnlinkDevice = viewModel::unlinkDevice
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshPermissions()
        if (viewModel.uiState.value.isPaired) {
            viewModel.refreshAll(forceSubscriptionCheck = true)
        }
    }
}
