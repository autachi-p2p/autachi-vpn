package com.ensody.peerlan

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * Material 3 with the green of the icon for controls and neutral backgrounds. The desktop app uses
 * the same colors, see material.rs.
 */
@Composable
internal fun PeerLanTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) darkColors else lightColors,
        content = content,
    )
}

private val lightColors: ColorScheme = lightColorScheme(
    primary = Color(0xFF1B7A3D),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFA1F5B2),
    onPrimaryContainer = Color(0xFF005323),
    secondary = Color(0xFF4C6450),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCEEAD2),
    onSecondaryContainer = Color(0xFF354C39),
    tertiary = Color(0xFF1F686E),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFAAEEF5),
    onTertiaryContainer = Color(0xFF024F55),
    error = Color(0xFFC00020),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD5),
    onErrorContainer = Color(0xFF930016),
    surface = Color(0xFFF5F5F5),
    onSurface = Color(0xFF1B1B1B),
    onSurfaceVariant = Color(0xFF474747),
    outline = Color(0xFF777777),
    outlineVariant = Color(0xFFCCCCCC),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAFAFA),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFFFFFFF),
    surfaceContainerHighest = Color(0xFFE4E4E4),
    surfaceVariant = Color(0xFFE4E4E4),
    inverseSurface = Color(0xFF303030),
    inverseOnSurface = Color(0xFFF2F2F2),
    inversePrimary = Color(0xFF85D997),
    background = Color(0xFFF5F5F5),
    onBackground = Color(0xFF1B1B1B),
    surfaceTint = Color(0xFF1B7A3D),
)

private val darkColors: ColorScheme = darkColorScheme(
    primary = Color(0xFF85D997),
    onPrimary = Color(0xFF003916),
    primaryContainer = Color(0xFF005323),
    onPrimaryContainer = Color(0xFFA1F5B2),
    secondary = Color(0xFFB2CDB6),
    onSecondary = Color(0xFF1F3524),
    secondaryContainer = Color(0xFF354C39),
    onSecondaryContainer = Color(0xFFCEEAD2),
    tertiary = Color(0xFF8ED2D9),
    onTertiary = Color(0xFF01363B),
    tertiaryContainer = Color(0xFF024F55),
    onTertiaryContainer = Color(0xFFAAEEF5),
    error = Color(0xFFFFB4AA),
    onError = Color(0xFF68000B),
    errorContainer = Color(0xFF930016),
    onErrorContainer = Color(0xFFFFDAD5),
    surface = Color(0xFF121212),
    onSurface = Color(0xFFE3E3E3),
    onSurfaceVariant = Color(0xFFC4C4C4),
    outline = Color(0xFF8E8E8E),
    outlineVariant = Color(0xFF444444),
    surfaceContainerLowest = Color(0xFF0C0C0C),
    surfaceContainerLow = Color(0xFF191919),
    surfaceContainer = Color(0xFF1E1E1E),
    surfaceContainerHigh = Color(0xFF2A2A2A),
    surfaceContainerHighest = Color(0xFF363636),
    surfaceVariant = Color(0xFF444444),
    inverseSurface = Color(0xFFE3E3E3),
    inverseOnSurface = Color(0xFF303030),
    inversePrimary = Color(0xFF126D34),
    background = Color(0xFF121212),
    onBackground = Color(0xFFE3E3E3),
    surfaceTint = Color(0xFF85D997),
)
