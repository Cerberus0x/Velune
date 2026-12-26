package com.apate.android.ui

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.*
import com.apate.android.R
import com.apate.android.ui.theme.ApateColors as Palette
import com.apate.android.ui.theme.ApateTypography

internal fun ApateUiState.canEnterVault() = recoveryState is RecoveryState.None &&
    operation !is OperationUiState.Processing && !showConfirmation

@Composable
private fun Modifier.pressAction(action: () -> Unit): Modifier {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) .977f else 1f, tween(if (pressed) 85 else 190), label = "press")
    return graphicsLayer { scaleX = scale; scaleY = scale }
        .clickable(interactionSource = source, indication = LocalIndication.current, role = Role.Button, onClick = action)
}

@Composable
internal fun VeluneHome(enter: (Int) -> Unit, legacy: () -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(
        Color(0xff0b1e4b), Palette.DeepBackground, Palette.Background))).safeDrawingPadding(),
        contentAlignment = Alignment.TopCenter) {
        val rowHeight = (maxHeight * .15f).coerceIn(90.dp, 140.dp)
        Column(Modifier.widthIn(max = 560.dp).fillMaxSize().verticalScroll(rememberScrollState())
            .heightIn(min = maxHeight)) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Velune", color = Palette.TextPrimary, style = ApateTypography.brand.copy(fontSize = 34.sp, lineHeight = 44.sp, letterSpacing = (-1.7).sp))
                Spacer(Modifier.weight(1f))
                Text("1.0", color = Color(0xffb4cdff), fontSize = 12.sp,
                    modifier = Modifier.border(1.dp, Palette.BorderSubtle, CircleShape).padding(horizontal = 12.dp, vertical = 6.dp))
            }
            Box(Modifier.fillMaxWidth().padding(horizontal = 22.dp).heightIn(min = 196.dp).aspectRatio(1.38f)
                .clip(RoundedCornerShape(28.dp)).pressAction { enter(1) }) {
                Image(painterResource(R.drawable.velune_coast), null, Modifier.matchParentSize(), contentScale = ContentScale.Crop, alignment = Alignment.CenterEnd)
                Box(Modifier.matchParentSize().background(Brush.verticalGradient(listOf(Color.Transparent, Color(0x43000922), Color(0xff030c26)))))
                Row(Modifier.align(Alignment.BottomStart).padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("加密文件", color = Color.White, fontSize = 26.sp, lineHeight = 34.sp)
                        Text("照片、视频和文档一起存", color = Color(0xffdbe7ff), fontSize = 13.sp)
                    }
                    Icon(Icons.Outlined.Add, null, Modifier.size(48.dp).background(Palette.Primary, CircleShape).padding(10.dp), tint = Color.White)
                }
            }
            Column(Modifier.padding(top = 8.dp)) {
                ActionRow("伪装外观", "用照片、视频或 PDF 做封面", Icons.Outlined.Layers, rowHeight) { enter(2) }
                HorizontalDivider(Modifier.padding(horizontal = 26.dp), Dp.Hairline, Palette.BorderSubtle)
                ActionRow("打开文件", "用密码或恢复密钥打开", Icons.Outlined.LockOpen, rowHeight) { enter(0) }
                HorizontalDivider(Modifier.padding(horizontal = 26.dp), Dp.Hairline, Palette.BorderSubtle)
                ActionRow("旧版 Apate 文件", "仅伪装与还原，不加密", Icons.Outlined.History, rowHeight, legacy)
            }
            Spacer(Modifier.weight(1f))
            Text("文件只在你的设备上处理", color = Palette.TextMuted, fontSize = 12.sp,
                modifier = Modifier.align(Alignment.CenterHorizontally).padding(vertical = 16.dp))
        }
    }
}

@Composable
private fun ActionRow(title: String, body: String, icon: ImageVector, height: Dp, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = height).pressAction(onClick)
        .padding(horizontal = 26.dp, vertical = 18.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        Icon(icon, null, Modifier.size(28.dp), tint = Color(0xffa4c4ff))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(title, color = Palette.TextPrimary, fontSize = 22.sp, lineHeight = 30.sp)
            Text(body, fontSize = 14.sp, lineHeight = 21.sp, color = Palette.TextSecondary)
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = Palette.TextMuted)
    }
}
