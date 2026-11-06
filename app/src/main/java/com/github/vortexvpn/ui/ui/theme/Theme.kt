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
    secondaryContainer = VortexSecondaryContainerDark,
    background = VortexSurfaceDark,
    surface = VortexSurfaceDark,
    surfaceContainer = VortexSurfaceContainerDark,
    surfaceContainerHigh = VortexSurfaceContainerDark,
    error = ExpiredRedBorder
)

private val LightColorScheme = lightColorScheme(
    primary = VortexPrimaryLight,
    onPrimary = VortexOnPrimaryLight,
    primaryContainer = VortexPrimaryContainerLight,
    onPrimaryContainer = VortexOnPrimaryContainerLight,
    secondary = VortexSecondaryLight,
    secondaryContainer = VortexSecondaryContainerLight,
    background = VortexSurfaceLight,
    surface = VortexSurfaceLight,
    surfaceContainer = VortexSurfaceContainerLight,
    surfaceContainerHigh = VortexSurfaceContainerLight,
    error = ExpiredRedBorder
)

val VortexShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp)
)

@Composable
fun VortexVpnTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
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
