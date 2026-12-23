package uz.shielduz.guard.ui.theme

import android.app.Activity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val ShieldDarkColorScheme = darkColorScheme(
    primary = CtaWhite,
    onPrimary = CtaOnWhite,
    primaryContainer = ObsidianSurface,
    onPrimaryContainer = TextPrimary,
    secondary = EmeraldAccent,
    onSecondary = ObsidianBackground,
    secondaryContainer = EmeraldSurface,
    onSecondaryContainer = EmeraldAccent,
    tertiary = TextSecondary,
    onTertiary = ObsidianBackground,
    background = ObsidianBackground,
    onBackground = TextPrimary,
    surface = ObsidianCard,
    onSurface = TextPrimary,
    surfaceVariant = ObsidianSurface,
    onSurfaceVariant = TextSecondary,
    outline = ObsidianBorder,
    outlineVariant = ObsidianBorder,
    error = DangerAccent,
    onError = TextPrimary,
    errorContainer = DangerSurface,
    onErrorContainer = DangerAccent
)

@Composable
fun ShieldUZTheme(content: @Composable () -> Unit) {
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                @Suppress("DEPRECATION")
                window.statusBarColor = ObsidianBackground.toArgb()
                @Suppress("DEPRECATION")
                window.navigationBarColor = ObsidianBackground.toArgb()
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = false
                controller.isAppearanceLightNavigationBars = false
            }
        }
    }

    MaterialTheme(
        colorScheme = ShieldDarkColorScheme,
        typography = ShieldTypography,
        content = content
    )
}
