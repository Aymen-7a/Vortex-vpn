package com.github.vortexvpn.ui.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

private val DarkColorScheme = darkColorScheme(
    primary = VortexPrimaryDark,
    onPrimary = VortexOnPrimaryDark,
    primaryContainer = VortexPrimaryContainerDark,
    onPrimaryContainer = VortexOnPrimaryContainerDark,
    secondary = VortexSecondaryDark,
    onSecondary = VortexOnSecondaryDark,
    secondaryContainer = VortexSecondaryContainerDark,
    onSecondaryContainer = VortexOnSecondaryContainerDark,
    background = VortexSurfaceDark,
    onBackground = VortexOnSurfaceDark,
    surface = VortexSurfaceDark,
    onSurface = VortexOnSurfaceDark,
    surfaceVariant = VortexSurfaceVariantDark,
    onSurfaceVariant = VortexOnSurfaceVariantDark,
    surfaceContainerLow = VortexSurfaceContainerLowDark,
    surfaceContainer = VortexSurfaceContainerDark,
    surfaceContainerHigh = VortexSurfaceContainerHighDark,
    surfaceContainerHighest = VortexSurfaceContainerHighestDark,
    outline = VortexOutlineDark,
    outlineVariant = VortexOutlineVariantDark,
    error = ExpiredRedBorder
)

private val LightColorScheme = lightColorScheme(
    primary = VortexPrimaryLight,
    onPrimary = VortexOnPrimaryLight,
    primaryContainer = VortexPrimaryContainerLight,
    onPrimaryContainer = VortexOnPrimaryContainerLight,
    secondary = VortexSecondaryLight,
    onSecondary = VortexOnSecondaryLight,
    secondaryContainer = VortexSecondaryContainerLight,
    onSecondaryContainer = VortexOnSecondaryContainerLight,
    background = VortexSurfaceLight,
    onBackground = VortexOnSurfaceLight,
    surface = VortexSurfaceLight,
    onSurface = VortexOnSurfaceLight,
    surfaceVariant = VortexSurfaceVariantLight,
    onSurfaceVariant = VortexOnSurfaceVariantLight,
    surfaceContainerLow = VortexSurfaceContainerLowLight,
    surfaceContainer = VortexSurfaceContainerLight,
    surfaceContainerHigh = VortexSurfaceContainerHighLight,
    surfaceContainerHighest = VortexSurfaceContainerHighestLight,
    outline = VortexOutlineLight,
    outlineVariant = VortexOutlineVariantLight,
    error = ExpiredRedBorder
)

val VortexShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp)
)

@Composable
fun VortexVpnTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColorScheme
        else -> LightColorScheme
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        shapes = VortexShapes,
        content = content
    )
}
