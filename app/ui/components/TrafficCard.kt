package com.cyberwarp.client.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cyberwarp.client.data.model.TrafficSample
import com.cyberwarp.client.service.TunnelRuntime
import com.cyberwarp.client.ui.theme.CyberCyan
import com.cyberwarp.client.ui.theme.CyberPurpleLight
import java.util.Locale

fun formatSpeed(bytesPerSec: Long): String =
    if (bytesPerSec >= 1_048_576)
        String.format(Locale.US, "%.2f MB/s", bytesPerSec / 1_048_576.0)
    else
        String.format(Locale.US, "%.1f KB/s", bytesPerSec / 1024.0)

@Composable
fun TrafficCard(history: List<TrafficSample>) {
    CyberCard {
        Text("Live traffic", style = MaterialTheme.typography.titleMedium)
        Row(Modifier.fillMaxWidth()) {
            SpeedStat("Download", formatSpeed(history.lastOrNull()?.down ?: 0), CyberPurpleLight, Icons.Rounded.ArrowDownward, Modifier.weight(1f))
            SpeedStat("Upload", formatSpeed(history.lastOrNull()?.up ?: 0), CyberCyan, Icons.Rounded.ArrowUpward, Modifier.weight(1f))
        }
        TrafficGraph(history, Modifier.fillMaxWidth().height(140.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("60s ago", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("now", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SpeedStat(label: String, value: String, color: Color, icon: ImageVector, modifier: Modifier) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, tint = color, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(6.dp))
        Column {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = color)
        }
    }
}

@Composable
fun TrafficGraph(history: List<TrafficSample>, modifier: Modifier = Modifier) {
    val downColor = CyberPurpleLight
    val upColor = CyberCyan
    val grid = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        repeat(4) { i ->
            val y = h * i / 3f
            drawLine(grid, Offset(0f, y), Offset(w, y), 1.dp.toPx())
        }
        if (history.size < 2) return@Canvas
        val maxV = (history.maxOf { maxOf(it.down, it.up) }).coerceAtLeast(100_000L) * 1.15f
        val offset = TunnelRuntime.WINDOW - history.size

        fun line(sel: (TrafficSample) -> Long): Path {
            val p = Path()
            history.forEachIndexed { i, s ->
                val x = w * (i + offset) / (TunnelRuntime.WINDOW - 1f)
                val y = h - h * sel(s) / maxV
                if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
            }
            return p
        }

        val down = line { it.down }
        val firstX = w * offset / (TunnelRuntime.WINDOW - 1f)
        val fill = Path().apply {
            addPath(down)
            lineTo(w, h); lineTo(firstX, h); close()
        }
        drawPath(fill, Brush.verticalGradient(listOf(downColor.copy(alpha = 0.35f), Color.Transparent)))
        drawPath(down, downColor, style = Stroke(2.5.dp.toPx(), cap = StrokeCap.Round))
        drawPath(line { it.up }, upColor, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))
    }
}
