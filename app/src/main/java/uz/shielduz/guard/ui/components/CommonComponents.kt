package uz.shielduz.guard.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import uz.shielduz.guard.R
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.ui.theme.CtaOnWhite
import uz.shielduz.guard.ui.theme.CtaWhite
import uz.shielduz.guard.ui.theme.DangerAccent
import uz.shielduz.guard.ui.theme.DangerBorder
import uz.shielduz.guard.ui.theme.DangerSurface
import uz.shielduz.guard.ui.theme.EmeraldAccent
import uz.shielduz.guard.ui.theme.EmeraldBorder
import uz.shielduz.guard.ui.theme.EmeraldSurface
import uz.shielduz.guard.ui.theme.ObsidianBorder
import uz.shielduz.guard.ui.theme.ObsidianCard
import uz.shielduz.guard.ui.theme.ObsidianSurface
import uz.shielduz.guard.ui.theme.TextMuted
import uz.shielduz.guard.ui.theme.TextPrimary
import uz.shielduz.guard.ui.theme.TextSecondary
import uz.shielduz.guard.ui.theme.WarningAccent
import uz.shielduz.guard.ui.theme.WarningBorder
import uz.shielduz.guard.ui.theme.WarningSurface

@Composable
fun ObsidianCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 16.dp,
    borderColor: Color = ObsidianBorder,
    backgroundColor: Color = ObsidianCard,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(cornerRadius),
        color = backgroundColor,
        border = BorderStroke(1.dp, borderColor),
        tonalElevation = 0.dp
    ) {
        Column(
            modifier = Modifier.padding(contentPadding),
            content = content
        )
    }
}

@Composable
fun ShieldBrandMark(
    size: Dp = 36.dp,
    showWordmark: Boolean = true
) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
                .background(ObsidianCard)
                .border(1.dp, ObsidianBorder, RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                painter = painterResource(id = R.drawable.ic_shield_logo),
                contentDescription = "ShieldUZ Guard",
                tint = Color.Unspecified,
                modifier = Modifier.size(size * 0.72f)
            )
        }
        if (showWordmark) {
            Spacer(modifier = Modifier.width(12.dp))
            Column {
                Text(
                    text = "ShieldUZ",
                    style = MaterialTheme.typography.titleMedium.copy(
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary
                    )
                )
                Text(
                    text = "GUARD",
                    style = MaterialTheme.typography.labelSmall.copy(
                        color = TextMuted
                    )
                )
            }
        }
    }
}

@Composable
fun PrimaryCtaButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    isLoading: Boolean = false
) {
    Button(
        onClick = onClick,
        enabled = enabled && !isLoading,
        modifier = modifier
            .fillMaxWidth()
            .height(50.dp),
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = CtaWhite,
            contentColor = CtaOnWhite,
            disabledContainerColor = ObsidianSurface,
            disabledContentColor = TextMuted
        ),
        elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp, 0.dp, 0.dp, 0.dp)
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(18.dp),
                strokeWidth = 2.dp,
                color = CtaOnWhite
            )
        } else {
            Text(
                text = text,
                style = MaterialTheme.typography.labelLarge.copy(
                    color = if (enabled) CtaOnWhite else TextMuted
                )
            )
        }
    }
}

@Composable
fun SecondaryOutlineButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    contentColor: Color = TextPrimary,
    borderColor: Color = ObsidianBorder
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(46.dp),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, borderColor),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = ObsidianCard,
            contentColor = contentColor,
            disabledContentColor = TextMuted
        )
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelLarge.copy(color = if (enabled) contentColor else TextMuted)
        )
    }
}

@Composable
fun StatusPill(
    label: String,
    dotColor: Color,
    backgroundColor: Color,
    borderColor: Color,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(backgroundColor)
            .border(1.dp, borderColor, RoundedCornerShape(999.dp))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(dotColor)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall.copy(
                color = dotColor,
                fontWeight = FontWeight.Medium
            )
        )
    }
}

@Composable
fun RiskBadge(riskLevel: RiskLevel, modifier: Modifier = Modifier) {
    val (bg, border, text) = when (riskLevel) {
        RiskLevel.SAFE -> Triple(EmeraldSurface, EmeraldBorder, EmeraldAccent)
        RiskLevel.HIGH -> Triple(DangerSurface, DangerBorder, DangerAccent)
        RiskLevel.MEDIUM, RiskLevel.LOW -> Triple(WarningSurface, WarningBorder, WarningAccent)
        RiskLevel.UNKNOWN -> Triple(ObsidianSurface, ObsidianBorder, TextSecondary)
    }

    StatusPill(
        label = riskLevel.badgeUz,
        dotColor = text,
        backgroundColor = bg,
        borderColor = border,
        modifier = modifier
    )
}
