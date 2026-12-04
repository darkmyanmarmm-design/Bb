package com.cyberwarp.client.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.*
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cyberwarp.client.data.model.ConnectionState
import com.cyberwarp.client.ui.theme.*

@Composable
fun ConnectButton(state: ConnectionState, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val active = state == ConnectionState.Connected
    val busy = state == ConnectionState.Connecting || state == ConnectionState.Disconnecting
    val accent by animateColorAsState(
        when (state) {
            ConnectionState.Connected -> CyberPurpleLight
            ConnectionState.Disconnected -> CyberMuted
            else -> CyberCyan
        }, tween(500), label = "accent"
    )
    val t = rememberInfiniteTransition(label = "fx")
    val pulse by t.animateFloat(0f, 1f, infiniteRepeatable(tween(1800, easing = LinearEasing)), label = "pulse")
    val sweep by t.animateFloat(0f, 360f, infiniteRepeatable(tween(1100, easing = LinearEasing)), label = "sweep")

    Box(
        modifier
            .size(220.dp)
            .clip(CircleShape)
            .clickable(role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val c = center
            val r = size.minDimension / 2f
            if (active) {
                drawCircle(accent.copy(alpha = (1f - pulse) * 0.35f), radius = r * (0.78f + 0.22f * pulse), center = c)
            }
            val disk = r * 0.78f
            drawCircle(
                Brush.radialGradient(listOf(accent.copy(alpha = 0.30f), CyberBg), center = c, radius = disk),
                radius = disk, center = c
            )
            drawCircle(accent, radius = disk, center = c, style = Stroke(4.dp.toPx()))
            if (busy) {
                val d = disk * 2
                drawArc(
                    accent, startAngle = sweep, sweepAngle = 90f, useCenter = false,
                    topLeft = Offset(c.x - disk, c.y - disk), size = Size(d, d),
                    style = Stroke(8.dp.toPx(), cap = StrokeCap.Round)
                )
            }
        }
        Icon(
            Icons.Rounded.PowerSettingsNew,
            contentDescription = if (active) "Disconnect" else "Connect",
            tint = accent, modifier = Modifier.size(72.dp)
        )
    }
}

@Composable
fun StatusBadge(state: ConnectionState, blocked: Boolean) {
    val (text, color) = when {
        blocked -> "Blocked" to CyberRed
        state == ConnectionState.Connected -> "Connected" to CyberGreen
        state == ConnectionState.Connecting -> "Connecting…" to CyberCyan
        state == ConnectionState.Disconnecting -> "Disconnecting…" to CyberCyan
        else -> "Disconnected" to CyberMuted
    }
    Row(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 14.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(color))
        Spacer(Modifier.width(8.dp))
        Text(text, color = color, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.labelLarge)
    }
}
