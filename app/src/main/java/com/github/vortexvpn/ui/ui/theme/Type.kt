package com.github.vortexvpn.ui.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// System glyphs preserve Arabic shaping. Keep tracking neutral in mixed-script labels.
private fun type(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) = TextStyle(
    fontWeight = weight,
    fontSize = size.sp,
    lineHeight = line.sp,
    letterSpacing = 0.sp
)

val Typography = Typography(
    headlineSmall = type(24, 34, FontWeight.SemiBold),
    titleLarge = type(21, 30, FontWeight.SemiBold),
    titleMedium = type(17, 26, FontWeight.SemiBold),
    titleSmall = type(15, 23, FontWeight.Medium),
    bodyLarge = type(16, 25),
    bodyMedium = type(14, 22),
    bodySmall = type(13, 20),
    labelLarge = type(14, 22, FontWeight.SemiBold),
    labelMedium = type(12, 19, FontWeight.Medium),
    labelSmall = type(11, 17, FontWeight.Medium)
)
