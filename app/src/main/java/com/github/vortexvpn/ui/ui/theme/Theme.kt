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
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.core.content.ContextCompat
import com.github.vortexvpn.R

// Read the same semantic palette as Material Views, including the optional black theme.
private fun palette(context: android.content.Context, dark: Boolean): androidx.compose.material3.ColorScheme {
    fun color(id: Int) = Color(ContextCompat.getColor(context, id))
    val base = if (dark) darkColorScheme() else lightColorScheme()
    val scheme = base.copy(
        primary = if (dark) color(R.color.vortex_primary_dark) else color(R.color.vortex_primary_light),
        onPrimary = if (dark) color(R.color.vortex_on_primary_dark) else color(R.color.vortex_on_primary_light),
        primaryContainer = if (dark) color(R.color.vortex_primary_container_dark) else color(R.color.vortex_primary_container_light),
        onPrimaryContainer = if (dark) color(R.color.vortex_on_primary_container_dark) else color(R.color.vortex_on_primary_container_light),
        secondary = if (dark) color(R.color.vortex_secondary_dark) else color(R.color.vortex_secondary_light),
        onSecondary = if (dark) color(R.color.vortex_on_secondary_dark) else color(R.color.vortex_on_secondary_light),
        secondaryContainer = if (dark) color(R.color.vortex_secondary_container_dark) else color(R.color.vortex_secondary_container_light),
        onSecondaryContainer = if (dark) color(R.color.vortex_on_secondary_container_dark) else color(R.color.vortex_on_secondary_container_light),
        tertiary = if (dark) color(R.color.vortex_tertiary_dark) else color(R.color.vortex_tertiary_light),
        onTertiary = if (dark) color(R.color.vortex_on_tertiary_dark) else color(R.color.vortex_on_tertiary_light),
        tertiaryContainer = if (dark) color(R.color.vortex_tertiary_container_dark) else color(R.color.vortex_tertiary_container_light),
        onTertiaryContainer = if (dark) color(R.color.vortex_on_tertiary_container_dark) else color(R.color.vortex_on_tertiary_container_light),
        background = if (dark) color(R.color.vortex_background_dark) else color(R.color.vortex_background_light),
        onBackground = if (dark) color(R.color.vortex_on_background_dark) else color(R.color.vortex_on_background_light),
        surface = if (dark) color(R.color.vortex_surface_dark) else color(R.color.vortex_surface_light),
        onSurface = if (dark) color(R.color.vortex_on_surface_dark) else color(R.color.vortex_on_surface_light),
        surfaceVariant = if (dark) color(R.color.vortex_surface_variant_dark) else color(R.color.vortex_surface_variant_light),
        onSurfaceVariant = if (dark) color(R.color.vortex_on_surface_variant_dark) else color(R.color.vortex_on_surface_variant_light),
        surfaceContainerLowest = if (dark) color(R.color.vortex_surface_container_lowest_dark) else color(R.color.vortex_surface_container_lowest_light),
        surfaceContainerLow = if (dark) color(R.color.vortex_surface_container_low_dark) else color(R.color.vortex_surface_container_low_light),
        surfaceContainer = if (dark) color(R.color.vortex_surface_container_dark) else color(R.color.vortex_surface_container_light),
        surfaceContainerHigh = if (dark) color(R.color.vortex_surface_container_high_dark) else color(R.color.vortex_surface_container_high_light),
        surfaceContainerHighest = if (dark) color(R.color.vortex_surface_container_highest_dark) else color(R.color.vortex_surface_container_highest_light),
        outline = if (dark) color(R.color.vortex_outline_dark) else color(R.color.vortex_outline_light),
        outlineVariant = if (dark) color(R.color.vortex_outline_variant_dark) else color(R.color.vortex_outline_variant_light),
        error = if (dark) color(R.color.vortex_error_dark) else color(R.color.vortex_error_light),
        onError = if (dark) color(R.color.vortex_on_error_dark) else color(R.color.vortex_on_error_light),
        errorContainer = if (dark) color(R.color.vortex_error_container_dark) else color(R.color.vortex_error_container_light),
        onErrorContainer = if (dark) color(R.color.vortex_on_error_container_dark) else color(R.color.vortex_on_error_container_light),
    )
    val black = dark && com.google.android.material.color.MaterialColors.getColor(
        context, android.R.attr.colorBackground, 0
    ) == android.graphics.Color.BLACK
    return if (!black) scheme else scheme.copy(
        background = Color.Black, surface = Color.Black,
        surfaceContainerLow = Color(0xFF101824), surfaceContainer = Color(0xFF121824),
        surfaceContainerHigh = Color(0xFF121824), surfaceContainerHighest = Color(0xFF1A2232)
    )
}

val VortexShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(20.dp),
    extraLarge = RoundedCornerShape(26.dp)
)

@Composable
fun VortexVpnTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        else -> remember(context, darkTheme) { palette(context, darkTheme) }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        shapes = VortexShapes,
        content = content
    )
}
