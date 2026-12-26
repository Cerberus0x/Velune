package com.apate.android.vault

import android.content.Context
import android.os.SystemClock
import android.text.format.Formatter
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.apate.android.ui.theme.ApateColors
import kotlinx.coroutines.delay

internal data class Work(
    val phase: Int, val done: Long = 0, val total: Long = 0, val legacy: String? = null,
    val started: Long = SystemClock.elapsedRealtime(),
    val background: Boolean = false, val notify: Boolean = false,
    val stopping: Boolean = false, val finished: Boolean = false, val error: Int = 0
) {
    val title get() = if (stopping) "正在取消" else legacy ?: when (phase) {
        0 -> "正在读取文件"
        1 -> "正在加密"
        2 -> "正在核对内容"
        3 -> "正在确认能否打开"
        4 -> "正在完成保存"
        5 -> "正在导出并核对"
        6 -> "正在检查封面"
        7 -> "正在添加封面"
        8 -> "正在核对文件"
        else -> "正在打开文件"
    }
    val percent get() = if (total > 0 && !stopping) (done.toDouble() / total * 100).toInt().coerceIn(0, 100) else null
    fun detail(context: Context): String {
        fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)
        return when {
            stopping -> "正在清理临时文件"
            phase == 7 -> "正在写入新文件"
            total > 0 -> size(done) + "  /  " + size(total)
            phase == 0 && done > 0 -> "已读取 " + size(done)
            phase == 4 -> "即将完成"
            else -> "请稍候"
        }
    }
}

@Composable
internal fun WorkScreen(work: Work, cancel: (() -> Unit)?, leave: (() -> Unit)? = null) {
    var confirm by remember { mutableStateOf(false) }
    val pct = work.percent
    val canCancel = cancel != null && !work.stopping && work.phase != 4
    val seconds by produceState(0L, work.started) {
        while (true) {
            value = (SystemClock.elapsedRealtime() - work.started).coerceAtLeast(0L) / 1000
            delay(1000)
        }
    }
    val elapsed = (seconds / 60).toString().padStart(2, '0') + ":" + (seconds % 60).toString().padStart(2, '0')
    val accent = Color(0xff92c7ff)
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val minimum = maxHeight
        val diameter = minOf(maxWidth * .72f, (maxHeight * .37f).coerceIn(148.dp, 276.dp))
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = minimum)
            .padding(vertical = 18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(if (leave != null) "加密文件" else if (work.legacy != null) "旧版 Apate 文件" else "Velune", color = accent, fontSize = 17.sp)
            Spacer(Modifier.weight(1f))
            Spacer(Modifier.height(18.dp))
            Box(Modifier.size(diameter).semantics(mergeDescendants = true) {
                progressBarRangeInfo = pct?.let { ProgressBarRangeInfo(it / 100f, 0f..1f) }
                    ?: ProgressBarRangeInfo.Indeterminate
            }, contentAlignment = Alignment.Center) {
                key(work.phase, work.legacy) {
                    val sweep by animateFloatAsState((pct ?: 0) * 3.6f, tween(220), label = "progress")
                    val angle = if (pct == null) rememberInfiniteTransition(label = "working")
                        .animateFloat(0f, 360f, infiniteRepeatable(tween(1600, easing = LinearEasing)), label = "orbit") else null
                    Canvas(Modifier.fillMaxSize()) {
                        drawCircle(Brush.radialGradient(listOf(Color(0x402865de), Color(0x003668ff))))
                        val track = Stroke(6.dp.toPx(), cap = StrokeCap.Round)
                        drawCircle(Color(0x402f67ca), style = track)
                        val start = (angle?.value ?: 0f) - 90f
                        val arc = if (pct == null) 78f else sweep
                        drawArc(Brush.linearGradient(listOf(Color(0xff3767ff), Color(0xff97eaff))), start, arc, false, style = track)
                        val a = Math.toRadians((start + arc).toDouble())
                        val head = center + Offset(kotlin.math.cos(a).toFloat(), kotlin.math.sin(a).toFloat()) * (size.width / 2)
                        drawCircle(Color(0x4036aaff), 10.dp.toPx(), head)
                        drawCircle(Color(0xffd5efff), 4.dp.toPx(), head)
                    }
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(if (pct == null) elapsed else "$pct%", fontSize = if (diameter < 185.dp) 31.sp else 43.sp, lineHeight = 54.sp)
                    Text(if (pct == null) "已用时间" else "本步进度", color = ApateColors.TextSecondary, fontSize = 14.sp)
                }
            }
            Spacer(Modifier.height(28.dp))
            Text(work.title, fontSize = 26.sp, lineHeight = 36.sp, modifier = Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite })
            Spacer(Modifier.height(8.dp))
            Text(work.detail(LocalContext.current) + if (pct == null) "" else "   ·   $elapsed", color = ApateColors.TextSecondary)
            if (leave != null) {
                Spacer(Modifier.height(24.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    listOf("读取", "加密", "核对", "验证", "保存").forEachIndexed { index, name ->
                        Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                            val color = if (work.phase >= index) accent else Color(0xff8697b4)
                            HorizontalDivider(thickness = 3.dp, color = if (work.phase >= index) accent else Color(0xff25375d))
                            Spacer(Modifier.height(8.dp))
                            Text(name, color = color, fontSize = 13.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.weight(1f))
            Spacer(Modifier.height(24.dp))
            Text(when {
                leave == null -> "请留在这里，直到处理完成"
                !work.background -> "正在准备后台加密"
                work.notify -> "可以切到其他应用，完成后会通知你"
                else -> "可以切到其他应用，回来查看进度"
            }, color = ApateColors.TextSecondary, fontSize = 14.sp)
            Spacer(Modifier.height(10.dp))
            if (leave != null) Button(leave, Modifier.fillMaxWidth().heightIn(min = 54.dp), enabled = work.background) { Text("转到后台") }
            if (canCancel) TextButton({ confirm = true }) { Text(if (leave == null) "取消" else "取消加密", color = accent) }
        }
    }
    if (canCancel && confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("停止处理？") }, text = { Text("原文件会保留") },
        dismissButton = { TextButton({ confirm = false }) { Text("继续处理") } },
        confirmButton = { Button({ confirm = false; cancel?.invoke() }) { Text("停止") } })
}
