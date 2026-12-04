package com.cyberwarp.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Scheme = darkColorScheme(
    primary = CyberPurple, onPrimary = Color.White,
    primaryContainer = CyberPurpleDeep, onPrimaryContainer = CyberPurpleLight,
    secondary = CyberCyan, onSecondary = Color.Black,
    secondaryContainer = CyberPurpleDeep, onSecondaryContainer = CyberPurpleLight,
    tertiary = CyberGreen,
    background = CyberBg, onBackground = CyberOnSurface,
    surface = CyberSurface, onSurface = CyberOnSurface,
    surfaceVariant = CyberSurfaceHigh, onSurfaceVariant = CyberMuted,
    surfaceContainerHigh = CyberSurfaceHigh,
    outline = CyberOutline, error = CyberRed
)

@Composable
fun CyberWarpTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = Scheme, content = content)
