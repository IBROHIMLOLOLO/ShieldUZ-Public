package uz.shielduz.guard.ui.pairing

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uz.shielduz.guard.ui.MainUiState
import uz.shielduz.guard.ui.components.ObsidianCard
import uz.shielduz.guard.ui.components.PrimaryCtaButton
import uz.shielduz.guard.ui.components.ShieldBrandMark
import uz.shielduz.guard.ui.theme.DangerAccent
import uz.shielduz.guard.ui.theme.DangerBorder
import uz.shielduz.guard.ui.theme.DangerSurface
import uz.shielduz.guard.ui.theme.ObsidianBackground
import uz.shielduz.guard.ui.theme.ObsidianBorder
import uz.shielduz.guard.ui.theme.ObsidianBorderStrong
import uz.shielduz.guard.ui.theme.ObsidianSurface
import uz.shielduz.guard.ui.theme.TextMuted
import uz.shielduz.guard.ui.theme.TextPrimary
import uz.shielduz.guard.ui.theme.TextSecondary
import uz.shielduz.guard.ui.theme.WarningAccent
import uz.shielduz.guard.ui.theme.WarningBorder
import uz.shielduz.guard.ui.theme.WarningSurface

@Composable
fun PairingScreen(
    state: MainUiState,
    onCodeChanged: (String) -> Unit,
    onSubmit: () -> Unit
) {
    val focusRequester = remember { FocusRequester() }
    val keyboardController = LocalSoftwareKeyboardController.current

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(ObsidianBackground)
            .safeDrawingPadding()
            .imePadding(),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 460.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(24.dp)
        ) {
            Column {
                ShieldBrandMark(size = 38.dp, showWordmark = true)

                Spacer(modifier = Modifier.height(36.dp))

                Text(
                    text = "Qurilmani ulash",
                    style = MaterialTheme.typography.displaySmall
                )
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "ShieldUZ Mini App ilovasida ko‘rsatilgan 6 xonali ulanish kodini kiriting. Ulangandan so‘ng yuklangan APK fayllar avtomatik tekshiriladi.",
                    style = MaterialTheme.typography.bodyLarge.copy(color = TextSecondary)
                )

                if (!state.kickedNotice.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(16.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(DangerSurface)
                            .border(1.dp, DangerBorder, RoundedCornerShape(12.dp))
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ErrorOutline,
                            contentDescription = null,
                            tint = DangerAccent,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = state.kickedNotice,
                            style = MaterialTheme.typography.bodyMedium.copy(color = DangerAccent)
                        )
                    }
                }

                if (state.hasMissingConfig) {
                    Spacer(modifier = Modifier.height(20.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(WarningSurface)
                            .border(1.dp, WarningBorder, RoundedCornerShape(12.dp))
                            .padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Info,
                            contentDescription = null,
                            tint = WarningAccent,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = "Ilova sozlamalari (API kalit) topilmadi. local.properties faylini tekshiring.",
                            style = MaterialTheme.typography.bodyMedium.copy(color = WarningAccent)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(24.dp))

                ObsidianCard {
                    Text(
                        text = "6 xonali ulanish kodi",
                        style = MaterialTheme.typography.labelMedium.copy(color = TextSecondary)
                    )
                    Spacer(modifier = Modifier.height(14.dp))

                    SixDigitCodeInput(
                        code = state.pairingCode,
                        hasError = state.pairingError != null,
                        enabled = !state.isPairing,
                        focusRequester = focusRequester,
                        onCodeChanged = onCodeChanged,
                        onDone = {
                            keyboardController?.hide()
                            if (state.pairingCode.length == 6) onSubmit()
                        }
                    )

                    if (state.pairingError != null) {
                        Spacer(modifier = Modifier.height(14.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(DangerSurface)
                                .border(1.dp, DangerBorder, RoundedCornerShape(10.dp))
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = DangerAccent,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = state.pairingError,
                                style = MaterialTheme.typography.bodyMedium.copy(color = DangerAccent)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(20.dp))

                    PrimaryCtaButton(
                        text = "Qurilmani ulash",
                        enabled = state.pairingCode.length == 6,
                        isLoading = state.isPairing,
                        onClick = {
                            keyboardController?.hide()
                            onSubmit()
                        }
                    )
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp, bottom = 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = "Barcha APK tekshiruvlari faqat ShieldUZ va mahalliy SHA-256 xesh orqali amalga oshiriladi.",
                    style = MaterialTheme.typography.labelSmall.copy(
                        color = TextMuted,
                        textAlign = TextAlign.Center,
                        lineHeight = 16.sp
                    )
                )
            }
        }
    }
}

@Composable
private fun SixDigitCodeInput(
    code: String,
    hasError: Boolean,
    enabled: Boolean,
    focusRequester: FocusRequester,
    onCodeChanged: (String) -> Unit,
    onDone: () -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(
                interactionSource = interactionSource,
                indication = null
            ) {
                focusRequester.requestFocus()
            }
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            for (index in 0 until 6) {
                val char = code.getOrNull(index)
                val isCurrent = index == code.length.coerceAtMost(5) && enabled && code.length < 6
                val borderColor = when {
                    hasError -> DangerAccent
                    isCurrent -> ObsidianBorderStrong
                    char != null -> ObsidianBorderStrong
                    else -> ObsidianBorder
                }

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(58.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(ObsidianSurface)
                        .border(1.dp, borderColor, RoundedCornerShape(12.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = char?.toString() ?: "—",
                        style = MaterialTheme.typography.headlineMedium.copy(
                            color = if (char != null) TextPrimary else TextMuted.copy(alpha = 0.45f),
                            fontWeight = FontWeight.SemiBold,
                            fontFeatureSettings = "tnum"
                        )
                    )
                }
            }
        }

        // Underlying real TextField for keyboard input, paste, and backspace
        BasicTextField(
            value = code,
            onValueChange = onCodeChanged,
            enabled = enabled,
            singleLine = true,
            cursorBrush = SolidColor(TextPrimary.copy(alpha = 0f)),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Number,
                imeAction = ImeAction.Done
            ),
            keyboardActions = KeyboardActions(onDone = { onDone() }),
            modifier = Modifier
                .fillMaxWidth()
                .height(58.dp)
                .focusRequester(focusRequester)
                .alpha(0.01f)
        )
    }
}
