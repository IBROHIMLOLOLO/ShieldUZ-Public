package uz.shielduz.guard.ui.dashboard

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.NotificationsNone
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.data.model.ScanHistoryRecord
import uz.shielduz.guard.ui.MainUiState
import uz.shielduz.guard.ui.components.ObsidianCard
import uz.shielduz.guard.ui.components.PrimaryCtaButton
import uz.shielduz.guard.ui.components.RiskBadge
import uz.shielduz.guard.ui.components.SecondaryOutlineButton
import uz.shielduz.guard.ui.components.ShieldBrandMark
import uz.shielduz.guard.ui.components.StatusPill
import uz.shielduz.guard.ui.theme.CtaOnWhite
import uz.shielduz.guard.ui.theme.CtaWhite
import uz.shielduz.guard.ui.theme.DangerAccent
import uz.shielduz.guard.ui.theme.DangerBorder
import uz.shielduz.guard.ui.theme.DangerSurface
import uz.shielduz.guard.ui.theme.EmeraldAccent
import uz.shielduz.guard.ui.theme.EmeraldBorder
import uz.shielduz.guard.ui.theme.EmeraldSurface
import uz.shielduz.guard.ui.theme.ObsidianBackground
import uz.shielduz.guard.ui.theme.ObsidianBorder
import uz.shielduz.guard.ui.theme.ObsidianCard
import uz.shielduz.guard.ui.theme.ObsidianSurface
import uz.shielduz.guard.ui.theme.TextMuted
import uz.shielduz.guard.ui.theme.TextPrimary
import uz.shielduz.guard.ui.theme.TextSecondary
import uz.shielduz.guard.ui.theme.WarningAccent
import uz.shielduz.guard.ui.theme.WarningBorder
import uz.shielduz.guard.ui.theme.WarningSurface
import uz.shielduz.guard.util.DateTimeUtils

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    state: MainUiState,
    onToggleProtection: (Boolean) -> Unit,
    onRefresh: () -> Unit,
    onFullScan: () -> Unit,
    onPickApkFile: () -> Unit,
    onDismissPickedVerdict: () -> Unit,
    onRequestStoragePermission: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onDeleteFile: (ScanHistoryRecord) -> Unit,
    onUnlinkDevice: () -> Unit
) {
    var selectedRecord by remember { mutableStateOf<ScanHistoryRecord?>(null) }
    var showUnlinkDialog by remember { mutableStateOf(false) }

    val session = state.session
    val isOwnerUnlimited = state.isOwnerUnlimited
    val isExpired = !isOwnerUnlimited && session?.isSubscriptionExpired == true
    val isMaintenanceBlocked = state.isMaintenanceBlocked
    val isActive = state.isProtectionActive
    val tarifTitle = session?.tarifTitleUz ?: "Bepul tarif (Himoya faol emas)"
    val perms = state.permissionStatus

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBackground)
            .statusBarsPadding()
            .navigationBarsPadding(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 520.dp),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Top Header
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    ShieldBrandMark(size = 34.dp, showWordmark = true)
                    IconButton(
                        onClick = onRefresh,
                        enabled = !state.isRefreshing,
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(ObsidianCard)
                            .border(1.dp, ObsidianBorder, RoundedCornerShape(10.dp))
                    ) {
                        if (state.isRefreshing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 1.8.dp,
                                color = TextPrimary
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.Refresh,
                                contentDescription = "Yangilash",
                                tint = TextSecondary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }

            // Prominent Tarif Status Card
            item {
                val isPaid = session?.isPaidPlan == true
                val badgeColor = when {
                    isOwnerUnlimited -> EmeraldAccent
                    isExpired -> DangerAccent
                    isPaid -> EmeraldAccent
                    else -> TextMuted
                }
                val badgeBg = when {
                    isOwnerUnlimited -> EmeraldSurface
                    isExpired -> DangerSurface
                    isPaid -> EmeraldSurface
                    else -> ObsidianSurface
                }
                val badgeBorder = when {
                    isOwnerUnlimited -> EmeraldBorder
                    isExpired -> DangerBorder
                    isPaid -> EmeraldBorder
                    else -> ObsidianBorder
                }

                ObsidianCard(
                    borderColor = if (isOwnerUnlimited || (isPaid && !isExpired)) EmeraldBorder else ObsidianBorder,
                    contentPadding = PaddingValues(14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(34.dp)
                                    .clip(RoundedCornerShape(9.dp))
                                    .background(badgeBg)
                                    .border(1.dp, badgeBorder, RoundedCornerShape(9.dp)),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.VerifiedUser,
                                    contentDescription = null,
                                    tint = badgeColor,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                            Column {
                                Text(
                                    text = "TARIF",
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        color = TextMuted,
                                        letterSpacing = 0.8.sp
                                    )
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = tarifTitle,
                                    style = MaterialTheme.typography.titleMedium.copy(
                                        color = TextPrimary,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                )
                            }
                        }

                        StatusPill(
                            label = when {
                                isOwnerUnlimited -> "∞ Cheksiz"
                                isExpired -> "Muddati tugagan"
                                isPaid -> "Faol"
                                else -> "Bepul"
                            },
                            dotColor = badgeColor,
                            backgroundColor = badgeBg,
                            borderColor = badgeBorder
                        )
                    }

                    if (!isOwnerUnlimited && !session?.paidUntil.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        HorizontalDivider(color = ObsidianBorder, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = if (isExpired) {
                                "Obuna tugagan sana: ${DateTimeUtils.formatLocalDate(session?.paidUntil)}"
                            } else {
                                "Amal qilish muddati: ${DateTimeUtils.formatLocalDate(session?.paidUntil)}"
                            },
                            style = MaterialTheme.typography.labelSmall.copy(
                                color = if (isExpired) DangerAccent else TextSecondary
                            )
                        )
                    }
                }
            }

            // Maintenance Mode Banner
            if (isMaintenanceBlocked) {
                item {
                    ObsidianCard(
                        backgroundColor = WarningSurface,
                        borderColor = WarningBorder,
                        contentPadding = PaddingValues(14.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Build,
                                contentDescription = null,
                                tint = WarningAccent,
                                modifier = Modifier.size(19.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Texnik ishlar olib borilmoqda",
                                    style = MaterialTheme.typography.titleMedium.copy(
                                        color = WarningAccent,
                                        fontSize = 14.sp
                                    )
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "Bulutli tekshiruvlar vaqtincha pauzada — mahalliy EICAR va xavfsizlik tahlili faol.",
                                    style = MaterialTheme.typography.bodyMedium.copy(color = TextSecondary)
                                )
                            }
                        }
                    }
                }
            }

            // Expired Subscription Banner
            if (isExpired) {
                item {
                    ObsidianCard(
                        backgroundColor = DangerSurface,
                        borderColor = DangerBorder,
                        contentPadding = PaddingValues(14.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = DangerAccent,
                                modifier = Modifier.size(20.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Obuna muddati tugagan — Mini App orqali uzaytiring",
                                    style = MaterialTheme.typography.titleMedium.copy(
                                        color = DangerAccent,
                                        fontSize = 14.sp
                                    )
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "Fon himoyasi vaqtincha to‘xtatilgan.",
                                    style = MaterialTheme.typography.bodyMedium.copy(color = TextSecondary)
                                )
                            }
                        }
                    }
                }
            }

            // Protection Status Card
            item {
                ObsidianCard(
                    contentPadding = PaddingValues(16.dp),
                    borderColor = if (isActive) EmeraldBorder else ObsidianBorder
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(44.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(if (isActive) EmeraldSurface else ObsidianSurface)
                                    .border(
                                        1.dp,
                                        if (isActive) EmeraldBorder else ObsidianBorder,
                                        RoundedCornerShape(12.dp)
                                    ),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Shield,
                                    contentDescription = null,
                                    tint = if (isActive) EmeraldAccent else TextMuted,
                                    modifier = Modifier.size(22.dp)
                                )
                            }

                            Column {
                                Text(
                                    text = when {
                                        state.isScanningApk -> "Scanning APK..."
                                        isActive -> "Himoya faol"
                                        else -> "Himoya pauzada"
                                    },
                                    style = MaterialTheme.typography.titleLarge.copy(color = TextPrimary)
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                StatusPill(
                                    label = when {
                                        state.isScanningApk -> state.scanningTargetName?.let { "Tekshirilmoqda: $it" } ?: "APK tekshirilmoqda"
                                        isOwnerUnlimited -> "Doimiy nazorat"
                                        isExpired -> "Obuna tugagan"
                                        isActive -> "Real vaqtda kuzatuv"
                                        else -> "O‘chirilgan"
                                    },
                                    dotColor = when {
                                        state.isScanningApk -> WarningAccent
                                        isOwnerUnlimited -> EmeraldAccent
                                        isExpired -> DangerAccent
                                        isActive -> EmeraldAccent
                                        else -> TextMuted
                                    },
                                    backgroundColor = when {
                                        state.isScanningApk -> WarningSurface
                                        isOwnerUnlimited -> EmeraldSurface
                                        isExpired -> DangerSurface
                                        isActive -> EmeraldSurface
                                        else -> ObsidianSurface
                                    },
                                    borderColor = when {
                                        state.isScanningApk -> WarningBorder
                                        isOwnerUnlimited -> EmeraldBorder
                                        isExpired -> DangerBorder
                                        isActive -> EmeraldBorder
                                        else -> ObsidianBorder
                                    }
                                )
                            }
                        }

                        Switch(
                            checked = isActive,
                            onCheckedChange = onToggleProtection,
                            enabled = !isExpired && !isOwnerUnlimited,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = CtaOnWhite,
                                checkedTrackColor = EmeraldAccent,
                                checkedBorderColor = EmeraldAccent,
                                uncheckedThumbColor = TextSecondary,
                                uncheckedTrackColor = ObsidianSurface,
                                uncheckedBorderColor = ObsidianBorder,
                                disabledCheckedThumbColor = CtaOnWhite,
                                disabledCheckedTrackColor = EmeraldAccent,
                                disabledCheckedBorderColor = EmeraldAccent,
                                disabledUncheckedThumbColor = TextMuted,
                                disabledUncheckedTrackColor = ObsidianSurface
                            )
                        )
                    }

                    if (!session?.deviceName.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = ObsidianBorder, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(
                            text = session?.deviceName.orEmpty(),
                            style = MaterialTheme.typography.labelMedium.copy(color = TextSecondary),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            // Mandatory Permissions Setup Wizard Card (Malwarebytes / Dr.Web style)
            item {
                ObsidianCard(
                    contentPadding = PaddingValues(14.dp),
                    borderColor = if (perms.allRequiredGranted) EmeraldBorder else WarningBorder
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column {
                            Text(
                                text = "Himoya ruxsatlari",
                                style = MaterialTheme.typography.titleMedium.copy(
                                    color = TextPrimary,
                                    fontWeight = FontWeight.SemiBold
                                )
                            )
                            Text(
                                text = "${perms.grantedCount}/${perms.totalCount} ruxsat faol",
                                style = MaterialTheme.typography.labelSmall.copy(
                                    color = if (perms.allRequiredGranted) EmeraldAccent else WarningAccent
                                )
                            )
                        }
                        StatusPill(
                            label = if (perms.allRequiredGranted) "Tayyor" else "Sozlanmagan",
                            dotColor = if (perms.allRequiredGranted) EmeraldAccent else WarningAccent,
                            backgroundColor = if (perms.allRequiredGranted) EmeraldSurface else WarningSurface,
                            borderColor = if (perms.allRequiredGranted) EmeraldBorder else WarningBorder
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    PermissionWizardRow(
                        icon = Icons.Rounded.FolderOpen,
                        title = "Fayllarga to‘liq ruxsat",
                        isGranted = perms.hasStorageAccess,
                        onEnable = onRequestStoragePermission
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    PermissionWizardRow(
                        icon = Icons.Rounded.NotificationsNone,
                        title = "Bildirishnomalar",
                        isGranted = perms.hasNotifications,
                        onEnable = onRequestNotificationPermission
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    PermissionWizardRow(
                        icon = Icons.Rounded.Layers,
                        title = "Boshqa ilovalar ustidan ogohlantirish",
                        isGranted = perms.hasOverlayPermission,
                        onEnable = onRequestOverlayPermission
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    PermissionWizardRow(
                        icon = Icons.Rounded.BatteryChargingFull,
                        title = "Orqa fonda uzluksiz ishlash",
                        isGranted = perms.isBatteryUnrestricted,
                        onEnable = onRequestBatteryOptimization
                    )
                }
            }

            // 2 Mini Stat Cards
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    StatCard(
                        label = "Tekshirilganlar",
                        value = state.totalScannedCount.toString(),
                        valueColor = TextPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    StatCard(
                        label = "Aniqlangan xavflar",
                        value = state.threatCount.toString(),
                        valueColor = if (state.threatCount > 0) DangerAccent else TextPrimary,
                        borderColor = if (state.threatCount > 0) DangerBorder else ObsidianBorder,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            // Malwarebytes-style Full Scan + File Picker Card
            item {
                ObsidianCard(contentPadding = PaddingValues(14.dp)) {
                    PrimaryCtaButton(
                        text = if (state.isManualScanning) "Tekshirilmoqda..." else "To‘liq skanerlash",
                        enabled = !isExpired && !state.isManualScanning,
                        isLoading = state.isManualScanning,
                        onClick = onFullScan
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(ObsidianSurface)
                            .border(1.dp, ObsidianBorder, RoundedCornerShape(12.dp))
                            .clickable(enabled = !state.isManualScanning && !isExpired) {
                                onPickApkFile()
                            }
                            .padding(horizontal = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.UploadFile,
                            contentDescription = null,
                            tint = TextPrimary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "APK fayl tanlab tekshirish",
                            style = MaterialTheme.typography.labelLarge.copy(color = TextPrimary)
                        )
                    }

                    // Live Progress Indicator
                    val progress = state.scanProgress
                    if (progress != null) {
                        Spacer(modifier = Modifier.height(12.dp))
                        val fraction = if (progress.totalCount > 0) {
                            (progress.completedCount.toFloat() / progress.totalCount.toFloat()).coerceIn(0f, 1f)
                        } else 0f

                        LinearProgressIndicator(
                            progress = { fraction },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(99.dp)),
                            color = EmeraldAccent,
                            trackColor = ObsidianSurface
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Radar,
                                    contentDescription = null,
                                    tint = EmeraldAccent,
                                    modifier = Modifier.size(14.dp)
                                )
                                Text(
                                    text = progress.currentTargetName,
                                    style = MaterialTheme.typography.labelSmall.copy(color = TextPrimary),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Text(
                                text = "${progress.completedCount}/${progress.totalCount}",
                                style = MaterialTheme.typography.labelSmall.copy(
                                    color = EmeraldAccent,
                                    fontFeatureSettings = "tnum"
                                )
                            )
                        }
                    }

                    // Final Full Scan Summary Card
                    val summary = state.fullScanSummary
                    if (summary != null && progress == null) {
                        Spacer(modifier = Modifier.height(12.dp))
                        val hasThreats = summary.threatCount > 0
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(if (hasThreats) DangerSurface else EmeraldSurface)
                                .border(
                                    1.dp,
                                    if (hasThreats) DangerBorder else EmeraldBorder,
                                    RoundedCornerShape(10.dp)
                                )
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = if (hasThreats) Icons.Rounded.WarningAmber else Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = if (hasThreats) DangerAccent else EmeraldAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = if (hasThreats) {
                                    "DIQQAT! ${summary.threatCount} ta xavf aniqlandi (${summary.filesScanned} fayl, ${summary.appsScanned} ilova)"
                                } else {
                                    "Qurilma toza! ${summary.filesScanned} fayl va ${summary.appsScanned} ilova tekshirildi"
                                },
                                style = MaterialTheme.typography.bodyMedium.copy(
                                    color = if (hasThreats) DangerAccent else EmeraldAccent
                                )
                            )
                        }
                    }
                }
            }

            // Picked APK Verdict Card
            val picked = state.latestPickedResult
            if (picked != null) {
                item {
                    val vBorder = when (picked.risk) {
                        RiskLevel.HIGH -> DangerBorder
                        RiskLevel.MEDIUM, RiskLevel.LOW -> WarningBorder
                        RiskLevel.SAFE -> EmeraldBorder
                        RiskLevel.UNKNOWN -> ObsidianBorder
                    }
                    val vBg = when (picked.risk) {
                        RiskLevel.HIGH -> DangerSurface
                        RiskLevel.MEDIUM, RiskLevel.LOW -> WarningSurface
                        RiskLevel.SAFE -> EmeraldSurface
                        RiskLevel.UNKNOWN -> ObsidianCard
                    }
                    ObsidianCard(
                        borderColor = vBorder,
                        backgroundColor = vBg,
                        contentPadding = PaddingValues(14.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Tanlangan fayl natijasi",
                                    style = MaterialTheme.typography.labelSmall.copy(color = TextSecondary)
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = picked.fileName,
                                    style = MaterialTheme.typography.titleMedium.copy(color = TextPrimary),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                RiskBadge(riskLevel = picked.risk)
                                IconButton(
                                    onClick = onDismissPickedVerdict,
                                    modifier = Modifier.size(28.dp)
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Close,
                                        contentDescription = "Yopish",
                                        tint = TextSecondary,
                                        modifier = Modifier.size(16.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Recent Detected Files Header
            item {
                Text(
                    text = "Oxirgi tekshiruvlar",
                    style = MaterialTheme.typography.titleMedium.copy(color = TextPrimary),
                    modifier = Modifier.padding(top = 4.dp, bottom = 2.dp)
                )
            }

            if (state.recentScans.isEmpty()) {
                item {
                    ObsidianCard(
                        contentPadding = PaddingValues(vertical = 28.dp, horizontal = 20.dp)
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(44.dp)
                                    .clip(CircleShape)
                                    .background(ObsidianSurface)
                                    .border(1.dp, ObsidianBorder, CircleShape),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Android,
                                    contentDescription = null,
                                    tint = TextMuted,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(
                                text = "Hozircha fayllar tekshirilmagan",
                                style = MaterialTheme.typography.titleMedium.copy(color = TextPrimary)
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Download, Telegram, WhatsApp va o‘rnatilgan ilovalar kuzatilmoqda.",
                                style = MaterialTheme.typography.bodyMedium.copy(color = TextMuted)
                            )
                        }
                    }
                }
            } else {
                itemsIndexed(
                    items = state.recentScans,
                    key = { index, record -> record.id ?: "${record.sha256}_${record.scannedAt}_$index" }
                ) { _, record ->
                    ScanHistoryItemRow(
                        record = record,
                        onClick = { selectedRecord = record }
                    )
                }
            }

            // Unlink Button Footer
            item {
                Spacer(modifier = Modifier.height(8.dp))
                SecondaryOutlineButton(
                    text = if (state.isUnlinking) "Uzilmoqda..." else "Uzish",
                    enabled = !state.isUnlinking,
                    contentColor = DangerAccent,
                    borderColor = DangerBorder,
                    onClick = { showUnlinkDialog = true },
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
    }

    val recordForSheet = selectedRecord
    if (recordForSheet != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedRecord = null },
            sheetState = sheetState,
            containerColor = ObsidianCard,
            contentColor = TextPrimary,
            tonalElevation = 0.dp
        ) {
            ScanDetailSheetContent(
                record = recordForSheet,
                onDelete = {
                    onDeleteFile(recordForSheet)
                    selectedRecord = null
                },
                onClose = { selectedRecord = null }
            )
        }
    }

    if (showUnlinkDialog) {
        AlertDialog(
            onDismissRequest = { showUnlinkDialog = false },
            containerColor = ObsidianCard,
            titleContentColor = TextPrimary,
            textContentColor = TextSecondary,
            icon = {
                Icon(
                    imageVector = Icons.Rounded.LinkOff,
                    contentDescription = null,
                    tint = DangerAccent
                )
            },
            title = {
                Text(text = "Qurilmani uzish", style = MaterialTheme.typography.titleLarge)
            },
            text = {
                Text(
                    text = "Ushbu qurilma ShieldUZ hisobingizdan uziladi va fon himoyasi to‘xtatiladi. Istalgan vaqtda yangi 6 xonali kod bilan qayta ulashingiz mumkin.",
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showUnlinkDialog = false
                        onUnlinkDevice()
                    }
                ) {
                    Text(text = "Uzish", color = DangerAccent, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showUnlinkDialog = false }) {
                    Text(text = "Bekor qilish", color = TextSecondary)
                }
            }
        )
    }
}

@Composable
private fun PermissionWizardRow(
    icon: ImageVector,
    title: String,
    isGranted: Boolean,
    onEnable: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(ObsidianSurface)
            .border(1.dp, if (isGranted) EmeraldBorder else ObsidianBorder, RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (isGranted) EmeraldAccent else TextSecondary,
            modifier = Modifier.size(18.dp)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge.copy(
                    color = TextPrimary,
                    fontSize = 13.sp
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = if (isGranted) "Yoniq" else "O‘chiq",
                style = MaterialTheme.typography.labelSmall.copy(
                    color = if (isGranted) EmeraldAccent else DangerAccent
                )
            )
        }
        if (isGranted) {
            Icon(
                imageVector = Icons.Rounded.CheckCircle,
                contentDescription = "Yoniq",
                tint = EmeraldAccent,
                modifier = Modifier.size(18.dp)
            )
        } else {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .background(CtaWhite)
                    .clickable(onClick = onEnable)
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text(
                    text = "Yoqish",
                    style = MaterialTheme.typography.labelSmall.copy(
                        color = CtaOnWhite,
                        fontWeight = FontWeight.SemiBold
                    )
                )
            }
        }
    }
}

@Composable
private fun StatCard(
    label: String,
    value: String,
    valueColor: Color,
    modifier: Modifier = Modifier,
    borderColor: Color = ObsidianBorder
) {
    ObsidianCard(
        modifier = modifier,
        borderColor = borderColor,
        contentPadding = PaddingValues(14.dp)
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.headlineMedium.copy(
                color = valueColor,
                fontWeight = FontWeight.SemiBold,
                fontFeatureSettings = "tnum"
            )
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium.copy(color = TextSecondary),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun ScanHistoryItemRow(
    record: ScanHistoryRecord,
    onClick: () -> Unit
) {
    val iconTint = when (record.risk) {
        RiskLevel.HIGH -> DangerAccent
        RiskLevel.MEDIUM, RiskLevel.LOW -> WarningAccent
        RiskLevel.SAFE -> EmeraldAccent
        RiskLevel.UNKNOWN -> TextSecondary
    }
    val iconBg = when (record.risk) {
        RiskLevel.HIGH -> DangerSurface
        RiskLevel.MEDIUM, RiskLevel.LOW -> WarningSurface
        RiskLevel.SAFE -> EmeraldSurface
        RiskLevel.UNKNOWN -> ObsidianSurface
    }

    ObsidianCard(
        modifier = Modifier.clickable(onClick = onClick),
        borderColor = if (record.risk == RiskLevel.HIGH) DangerBorder else ObsidianBorder,
        contentPadding = PaddingValues(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(iconBg),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Android,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(20.dp)
                )
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = record.fileName,
                    style = MaterialTheme.typography.titleMedium.copy(color = TextPrimary),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                val subtitle = buildString {
                    when {
                        record.totalEngines > 0 -> append("${record.maliciousCount + record.suspiciousCount}/${record.totalEngines} dvijok")
                        !record.threatLabel.isNullOrBlank() -> append(record.threatLabel)
                        record.riskScore > 0 -> append("Xavf balli: ${record.riskScore}/100")
                    }
                    if (isNotEmpty()) append(" • ")
                    append(DateTimeUtils.formatRelativeUz(record.scannedAt))
                }
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall.copy(color = TextMuted),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            RiskBadge(riskLevel = record.risk)
        }
    }
}

@Composable
private fun ScanDetailSheetContent(
    record: ScanHistoryRecord,
    onDelete: () -> Unit,
    onClose: () -> Unit
) {
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(text = "Tekshiruv tafsilotlari", style = MaterialTheme.typography.titleLarge)
            RiskBadge(riskLevel = record.risk)
        }

        HorizontalDivider(color = ObsidianBorder, thickness = 1.dp)

        DetailField(label = "Fayl / ilova nomi", value = record.fileName)
        DetailField(
            label = "Xavf darajasi",
            value = buildString {
                append(record.risk.labelUz)
                if (record.riskScore > 0) append(" • Ball: ${record.riskScore}/100")
                if (!record.threatLabel.isNullOrBlank()) append(" (${record.threatLabel})")
            }
        )
        DetailField(
            label = "ShieldUZ natijasi",
            value = if (record.totalEngines > 0) {
                "Zararli: ${record.maliciousCount}, Shubhali: ${record.suspiciousCount} / Jami: ${record.totalEngines}"
            } else if (!record.threatLabel.isNullOrBlank()) {
                record.threatLabel
            } else {
                "Mahalliy tahlil bajarildi"
            }
        )

        if (record.dangerousPermissions.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "Aniqlangan xavfli ruxsatlar",
                    style = MaterialTheme.typography.labelSmall.copy(color = TextMuted)
                )
                record.dangerousPermissions.forEach { perm ->
                    Text(
                        text = "• $perm",
                        style = MaterialTheme.typography.bodyMedium.copy(color = DangerAccent)
                    )
                }
            }
        }

        DetailField(label = "Tekshirilgan vaqt", value = DateTimeUtils.formatLocalDateTime(record.scannedAt))

        if (record.sha256.isNotBlank()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(ObsidianSurface)
                    .border(1.dp, ObsidianBorder, RoundedCornerShape(10.dp))
                    .clickable {
                        clipboard.setText(AnnotatedString(record.sha256))
                    }
                    .padding(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(text = "SHA-256", style = MaterialTheme.typography.labelSmall)
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = "Nusxa olish",
                        tint = TextMuted,
                        modifier = Modifier.size(14.dp)
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = record.sha256,
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = TextPrimary
                    )
                )
            }
        }

        Spacer(modifier = Modifier.height(4.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (record.filePath.isNotBlank() &&
                !record.filePath.startsWith("content://") &&
                record.packageName.isNullOrBlank()
            ) {
                SecondaryOutlineButton(
                    text = "O‘chirish",
                    onClick = onDelete,
                    contentColor = DangerAccent,
                    borderColor = DangerBorder,
                    modifier = Modifier.weight(1f)
                )
            }
            SecondaryOutlineButton(
                text = "Yopish",
                onClick = onClose,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun DetailField(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(text = label, style = MaterialTheme.typography.labelSmall.copy(color = TextMuted))
        Text(text = value, style = MaterialTheme.typography.bodyMedium.copy(color = TextPrimary))
    }
}
