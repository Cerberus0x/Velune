package com.apate.android.ui

import android.net.Uri
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.heightIn
import com.apate.android.operation.OperationErrorCode.*
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.automirrored.filled.Launch
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import com.apate.android.vault.Work
import com.apate.android.vault.WorkScreen
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.testTag
import com.apate.android.R
import com.apate.android.core.LegacyConfidence
import com.apate.android.operation.JournalPhase
import com.apate.android.operation.OperationError
import com.apate.android.operation.OutputMode
import com.apate.android.operation.RecoveryAction
import com.apate.android.operation.RecoverySummary
import com.apate.android.storage.AccessCapability
import com.apate.android.ui.theme.ApateColors
import com.apate.android.ui.theme.ApateShapes
import com.apate.android.ui.theme.ApateSpacing
import com.apate.android.ui.theme.ApateTypography

/** Candidate C's single-page presentation layer. Business decisions remain in [ApateViewModel]. */
@Composable
fun ApateScreen(
    state: ApateUiState,
    onActionChanged: (ScreenAction) -> Unit,
    onChooseSource: () -> Unit,
    onChooseCustomMask: () -> Unit,
    onMaskChoiceChanged: (MaskChoice) -> Unit,
    onOutputModeChanged: (OutputMode) -> Unit,
    onStart: () -> Unit,
    onConfirm: () -> Unit,
    onDismissConfirmation: () -> Unit,
    onRecover: (RecoveryAction) -> Unit,
    onChooseRecoverySource: () -> Unit,
    onOpenFile: (Uri) -> Unit,
    onVault: (() -> Unit)? = null,
) {
    val scrollState = rememberScrollState()
    val busy = state.operation is OperationUiState.Processing
    val normalOperationsAllowed = ApateUiRules.normalOperationsAllowed(state.recoveryState)
    val normalControlsEnabled = !busy && normalOperationsAllowed

    val processing = state.operation as? OperationUiState.Processing
    if (processing != null) {
        val progress = processing.progress
        val started = remember { android.os.SystemClock.elapsedRealtime() }
        val label = when (progress?.stage) {
            "写入面具" -> "正在添加封面"
            "还原文件头" -> "正在还原文件"
            "复制原始负载" -> "正在复制内容"
            "写入恢复数据" -> "正在保存文件"
            else -> "正在处理"
        }
        androidx.activity.compose.BackHandler { }
        ApateBackground {
            Box(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = ApateSpacing.lg)) {
                WorkScreen(Work(10, progress?.completedBytes ?: 0, progress?.totalBytes ?: 0, legacy = label, started = started), null)
            }
        }
        return
    }
    ApateBackground {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .verticalScroll(scrollState)
                .padding(horizontal = ApateSpacing.lg)
                .padding(top = ApateSpacing.md, bottom = ApateSpacing.xxl),
            verticalArrangement = Arrangement.spacedBy(ApateSpacing.lg),
        ) {
            ApateHeader(
                selected = state.action,
                enabled = normalControlsEnabled,
                onSelected = onActionChanged,
            )

            if (onVault != null) {
                OutlinedButton(
                    onClick = onVault,
                    enabled = normalControlsEnabled && !state.showConfirmation,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("返回首页") }
            }

            RecoverySurface(
                state = state.recoveryState,
                enabled = !busy,
                onRecover = onRecover,
                onChooseRecoverySource = onChooseRecoverySource,
            )

            SelectedFileHero(
                source = state.source,
                access = state.access,
                enabled = normalControlsEnabled,
                onChoose = onChooseSource,
            )

            FormatSelector(
                action = state.action,
                selected = state.maskChoice,
                customMask = state.customMask,
                enabled = normalControlsEnabled,
                onSelected = onMaskChoiceChanged,
                onChooseCustomMask = onChooseCustomMask,
            )

            OutputPanel(
                state = state,
                controlsEnabled = normalControlsEnabled,
                onOutputModeChanged = onOutputModeChanged,
                onStart = onStart,
            )
            OperationStatusSurface(state.operation, state.recoveryState, onOpenFile)
            CerberusSignature(modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(ApateSpacing.xs))
        }
    }

    val error = state.operation as? OperationUiState.Error
    val dismissed = remember(state.operation) { mutableStateOf(false) }
    if (error != null && !dismissed.value && !state.showConfirmation) {
        AlertDialog(
            onDismissRequest = { dismissed.value = true },
            title = { Text("这次没能完成") },
            text = { Text(legacyReason(error)) },
            confirmButton = { TextButton({ dismissed.value = true }) { Text("知道了") } },
        )
    }
    ConfirmationDialog(state = state, onConfirm = onConfirm, onDismiss = onDismissConfirmation)
}

@Composable
private fun ApateBackground(content: @Composable () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    colors = listOf(ApateColors.Background, ApateColors.DeepBackground, ApateColors.Background),
                ),
            ),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(
                    Brush.radialGradient(
                        colors = listOf(ApateColors.Ambient.copy(alpha = 0.76f), Color.Transparent),
                        radius = 780f,
                    ),
                ),
        )
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopStart) {
            CompositionLocalProvider(LocalContentColor provides ApateColors.TextPrimary) {
                content()
            }
        }
    }
}

@Composable
private fun ApateHeader(selected: ScreenAction, enabled: Boolean, onSelected: (ScreenAction) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text("Velune", style = ApateTypography.brand.copy(fontSize = 34.sp, lineHeight = 40.sp, letterSpacing = (-1.7).sp), maxLines = 1)
            Text("旧版 Apate · 不加密", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
        }
        ActionModeSwitch(selected = selected, enabled = enabled, onSelected = onSelected)
    }
}

@Composable
private fun ActionModeSwitch(selected: ScreenAction, enabled: Boolean, onSelected: (ScreenAction) -> Unit) {
    Surface(
        modifier = Modifier.widthIn(min = 136.dp, max = 150.dp).height(48.dp),
        shape = ApateShapes.pill,
        color = ApateColors.Control,
        border = BorderStroke(1.dp, ApateColors.BorderSubtle),
    ) {
        BoxWithConstraints(Modifier.fillMaxSize().padding(3.dp)) {
            val indicatorWidth = maxWidth / 2
            val indicatorOffset = animateDpAsState(
                targetValue = if (selected == ScreenAction.DISGUISE) 0.dp else indicatorWidth,
                animationSpec = tween(durationMillis = 240),
                label = "actionIndicatorOffset",
            )
            Box(
                Modifier
                    .offset { IntOffset(indicatorOffset.value.roundToPx(), 0) }
                    .width(indicatorWidth)
                    .fillMaxHeight()
                    .clip(ApateShapes.pill)
                    .background(ApateColors.Primary),
            )
            Row(Modifier.fillMaxSize()) {
                ModeOption(
                    action = ScreenAction.DISGUISE,
                    selected = selected == ScreenAction.DISGUISE,
                    enabled = enabled,
                    onClick = { onSelected(ScreenAction.DISGUISE) },
                    modifier = Modifier.testTag("apate_mode_disguise"),
                )
                ModeOption(
                    action = ScreenAction.REVEAL,
                    selected = selected == ScreenAction.REVEAL,
                    enabled = enabled,
                    onClick = { onSelected(ScreenAction.REVEAL) },
                    modifier = Modifier.testTag("apate_mode_reveal"),
                )
            }
        }
    }
}

@Composable
private fun RowScope.ModeOption(
    action: ScreenAction,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val label = if (action == ScreenAction.DISGUISE) "伪装" else "还原"
    Box(
        modifier = modifier
            .weight(1f)
            .fillMaxSize()
            .clip(ApateShapes.pill)
            .selectable(selected = selected, enabled = enabled, role = Role.Tab, onClick = onClick)
            .semantics {
                this.selected = selected
                this.role = Role.Tab
                stateDescription = if (selected) "已选择" else "未选择"
            },
        contentAlignment = Alignment.Center,
    ) {
        Text(label, style = ApateTypography.primaryAction.copy(fontSize = 16.sp), color = if (selected) ApateColors.TextPrimary else ApateColors.TextSecondary)
    }
}

@Composable
private fun SelectedFileHero(source: SelectedDocument?, access: AccessCapability, enabled: Boolean, onChoose: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 184.dp, max = 216.dp)
            .semantics {
                contentDescription = source?.let { "已选择文件 ${it.displayName}" } ?: "还没选文件"
            }
            .testTag("apate_selected_file"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Image(
            painter = androidx.compose.ui.res.painterResource(R.drawable.apate_hero),
            contentDescription = "旧版文件",
            contentScale = ContentScale.Fit,
            modifier = Modifier
                .weight(0.45f)
                .fillMaxSize()
                .padding(end = ApateSpacing.sm)
                .graphicsLayer {
                    scaleX = 1.16f
                    scaleY = 1.16f
                    translationY = 10.dp.toPx()
                },
        )
        Column(
            modifier = Modifier.weight(0.55f).padding(start = ApateSpacing.sm),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.Start,
        ) {
            if (source == null) {
                Text("还没选文件", style = ApateTypography.chineseHeading.copy(fontSize = 18.sp), color = ApateColors.TextSecondary)
                Spacer(Modifier.height(ApateSpacing.sm))
                OutlinedButton(
                    onClick = onChoose,
                    enabled = enabled,
                    contentPadding = PaddingValues(horizontal = 12.dp),
                    modifier = Modifier.heightIn(min=48.dp).semantics { contentDescription = "选择文件" },
                    shape = ApateShapes.pill,
                    border = BorderStroke(1.dp, ApateColors.BorderAccent),
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(ApateSpacing.xs))
                    Text("选择文件", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                }
            } else {
                Text(
                    source.displayName,
                    style = ApateTypography.fileTitle.copy(fontSize = 21.sp),
                    color = ApateColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    "${source.document.size?.let(::formatByteSize) ?: "大小未知"} · ${source.document.providerDescription}",
                    style = ApateTypography.chineseBody,
                    color = ApateColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(ApateSpacing.md))
                Text(
                    if (access == AccessCapability.IN_PLACE_READY) "支持快速原地处理" else "将创建新的输出文件",
                    style = ApateTypography.chineseBody.copy(fontSize = 11.sp),
                    color = ApateColors.TextMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(ApateSpacing.xs))
                OutlinedButton(
                    onClick = onChoose,
                    enabled = enabled,
                    modifier = Modifier.height(48.dp),
                    shape = ApateShapes.pill,
                    border = BorderStroke(1.dp, ApateColors.BorderAccent),
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(ApateSpacing.xs))
                    Text("更换", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                }
            }
        }
    }
}

private data class FormatItem(val choice: MaskChoice, val label: String)

@Composable
private fun FormatSelector(
    action: ScreenAction,
    selected: MaskChoice,
    customMask: SelectedDocument?,
    enabled: Boolean,
    onSelected: (MaskChoice) -> Unit,
    onChooseCustomMask: () -> Unit,
) {
    val disguiseItems = listOf(
        FormatItem(MaskChoice.ONE_KEY, "快速伪装"),
        FormatItem(MaskChoice.JPG, "JPG"),
        // Candidate C's visual order is MP4 then MOV; callbacks retain the real enum mapping.
        FormatItem(MaskChoice.MP4, "MP4"),
        FormatItem(MaskChoice.MOV, "MOV"),
        FormatItem(MaskChoice.EXE, "EXE"),
        FormatItem(MaskChoice.CUSTOM, "自定义"),
    )
    AnimatedContent(
        targetState = action,
        modifier = Modifier.fillMaxWidth().testTag("apate_format_selector"),
        transitionSpec = {
            val enteringFromRight = targetState == ScreenAction.REVEAL
            val enter = slideInHorizontally(tween(280)) { width -> if (enteringFromRight) width else -width } + fadeIn(tween(220))
            val exit = slideOutHorizontally(tween(280)) { width -> if (enteringFromRight) -width else width } + fadeOut(tween(180))
            (enter togetherWith exit).using(SizeTransform(clip = false))
        },
        label = "formatModeTransition",
    ) { displayedAction ->
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(ApateSpacing.md),
        ) {
            Text(
                if (displayedAction == ScreenAction.REVEAL) "还原方式" else "伪装方式",
                style = ApateTypography.chineseHeading,
                modifier = Modifier.semantics { heading() },
            )
            if (displayedAction == ScreenAction.REVEAL) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center) {
                    FormatChoice(
                        item = FormatItem(MaskChoice.ONE_KEY, "自动识别"),
                        selected = true,
                        enabled = false,
                        onClick = {},
                        modifier = Modifier.width(96.dp).testTag("apate_reveal_auto_detect"),
                    )
                }
            } else {
                disguiseItems.chunked(3).forEach { line ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        line.forEach { item ->
                            FormatChoice(item, item.choice == selected, enabled, { onSelected(item.choice) }, Modifier.weight(1f))
                        }
                    }
                }
            }
            if (displayedAction == ScreenAction.DISGUISE && selected == MaskChoice.CUSTOM) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = ApateShapes.control,
                    color = ApateColors.Control,
                    border = BorderStroke(1.dp, ApateColors.BorderSubtle),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = ApateSpacing.lg, vertical = ApateSpacing.sm),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Default.Description, contentDescription = null, tint = ApateColors.TextAccent)
                        Spacer(Modifier.width(ApateSpacing.sm))
                        Text(
                            customMask?.displayName ?: "还没选封面",
                            modifier = Modifier.weight(1f),
                            style = ApateTypography.chineseBody,
                            color = if (customMask == null) ApateColors.TextSecondary else ApateColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        OutlinedButton(
                            onClick = onChooseCustomMask,
                            enabled = enabled,
                            modifier = Modifier.height(48.dp).semantics { contentDescription = "选择封面" },
                            shape = ApateShapes.pill,
                            border = BorderStroke(1.dp, ApateColors.BorderAccent),
                        ) { Text("选择封面", style = ApateTypography.primaryAction.copy(fontSize = 14.sp)) }
                    }
                }
            }
        }
    }
}

@Composable
private fun FormatChoice(item: FormatItem, selected: Boolean, enabled: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(16.dp)
    Box(modifier.heightIn(min = 48.dp)
        .clip(shape)
        .background(if (selected) Color(0xff204da4) else Color(0xff101e3c))
        .border(1.dp, if (selected) ApateColors.TextAccent else ApateColors.BorderSubtle, shape)
        .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
        .semantics { stateDescription = if (selected) "已选择" else "未选择" }
        .padding(horizontal = 4.dp, vertical = 9.dp), contentAlignment = Alignment.Center) {
        Text(item.label, style = ApateTypography.chineseBody.copy(fontSize = 14.sp),
            color = if (selected) ApateColors.TextPrimary else ApateColors.TextSecondary)
    }
}

@Composable
private fun OutputPanel(
    state: ApateUiState,
    controlsEnabled: Boolean,
    onOutputModeChanged: (OutputMode) -> Unit,
    onStart: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = ApateShapes.panel,
        color = ApateColors.Panel,
        border = BorderStroke(1.dp, ApateColors.BorderSubtle),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = ApateSpacing.xl, vertical = ApateSpacing.xxl),
            verticalArrangement = Arrangement.spacedBy(ApateSpacing.lg),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("保存方式", style = ApateTypography.chineseHeading)
                Spacer(Modifier.weight(1f))
                Icon(Icons.Default.Description, contentDescription = null, tint = ApateColors.TextAccent, modifier = Modifier.size(18.dp))
            }
            OutputModeSwitch(state = state, enabled = controlsEnabled, onSelected = onOutputModeChanged)
            CapabilityNotice(state.access)
            SafetyNotice(state)
            OutputNameAndPrivacyNotice(state)
            HorizontalDivider(color = ApateColors.BorderSubtle)
            PrimaryOperationButton(state, controlsEnabled, onStart)
        }
    }
}

@Composable
private fun OutputModeSwitch(state: ApateUiState, enabled: Boolean, onSelected: (OutputMode) -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth().height(52.dp),
        shape = ApateShapes.control,
        color = ApateColors.Control.copy(alpha = 0.5f),
        border = BorderStroke(1.dp, ApateColors.BorderSubtle),
    ) {
        BoxWithConstraints(Modifier.fillMaxSize().padding(2.dp)) {
            val indicatorWidth = maxWidth / 2
            val indicatorOffset = animateDpAsState(
                targetValue = if (state.outputMode == OutputMode.IN_PLACE) 0.dp else indicatorWidth,
                animationSpec = tween(durationMillis = 240),
                label = "outputIndicatorOffset",
            )
            Box(
                Modifier
                    .offset { IntOffset(indicatorOffset.value.roundToPx(), 0) }
                    .width(indicatorWidth)
                    .fillMaxHeight()
                    .clip(ApateShapes.control)
                    .background(ApateColors.Primary.copy(alpha = 0.36f)),
            )
            Row(Modifier.fillMaxSize()) {
                OutputModeOption(
                    mode = OutputMode.IN_PLACE,
                    selected = state.outputMode == OutputMode.IN_PLACE,
                    enabled = enabled,
                    onClick = { onSelected(OutputMode.IN_PLACE) },
                    modifier = Modifier.testTag("apate_output_in_place"),
                )
                OutputModeOption(
                    mode = OutputMode.SAVE_AS,
                    selected = state.outputMode == OutputMode.SAVE_AS,
                    enabled = enabled,
                    onClick = { onSelected(OutputMode.SAVE_AS) },
                    modifier = Modifier.testTag("apate_output_save_as"),
                )
            }
        }
    }
}

@Composable
private fun RowScope.OutputModeOption(
    mode: OutputMode,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier,
) {
    val label = if (mode == OutputMode.IN_PLACE) "原地处理" else "另存为"
    Box(
        modifier = modifier
            .weight(1f)
            .height(48.dp)
            .clip(ApateShapes.control)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .semantics {
                this.selected = selected
                this.role = Role.RadioButton
                stateDescription = if (selected) "已选择" else "未选择"
            },
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
            if (selected) Icon(Icons.Default.Check, contentDescription = null, tint = ApateColors.TextPrimary, modifier = Modifier.size(18.dp))
            else if (mode == OutputMode.SAVE_AS) Icon(Icons.Default.Download, contentDescription = null, tint = ApateColors.TextSecondary, modifier = Modifier.size(18.dp))
            Text(
                label,
                style = ApateTypography.primaryAction.copy(fontSize = 16.sp),
                color = when {
                    selected -> ApateColors.TextPrimary
                    enabled -> ApateColors.TextSecondary
                    else -> ApateColors.TextMuted
                },
            )
        }
    }
}

@Composable
private fun CapabilityNotice(access: AccessCapability) {
    val (icon, text, color) = when (access) {
        AccessCapability.UNKNOWN -> Triple(Icons.Default.Info, "正在检查保存方式", ApateColors.TextSecondary)
        AccessCapability.IN_PLACE_READY -> Triple(Icons.Default.Check, "可以直接修改原件，也可以另存一份", ApateColors.TextSecondary)
        is AccessCapability.SAVE_AS_ONLY -> Triple(Icons.Default.CloudUpload, "请另存一份，大文件需要一些时间", ApateColors.TextSecondary)
        is AccessCapability.READ_ONLY -> Triple(Icons.Default.Download, "原件只读，请另存一份", ApateColors.TextSecondary)
        is AccessCapability.UNAVAILABLE -> Triple(Icons.Default.ErrorOutline, "请重新选择文件", ApateColors.Error)
    }
    Row(
        modifier = Modifier.fillMaxWidth().semantics { contentDescription = text },
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm),
    ) {
        Icon(icon, contentDescription = null, tint = if (access == AccessCapability.IN_PLACE_READY) ApateColors.Primary else color, modifier = Modifier.size(18.dp))
        Text(text, style = ApateTypography.chineseBody, color = color)
    }
}

@Composable
private fun SafetyNotice(state: ApateUiState) {
    val text = when {
        state.access is AccessCapability.UNAVAILABLE -> "请检查文件是否还在原来的位置"
        state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.Deferred -> "另存时会检查整个文件，原件保持不变"
        state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.Invalid -> "没找到旧版内容，请换个文件"
        state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.Checking && state.source != null -> "正在检查文件"
        state.action == ScreenAction.REVEAL && state.revealPreflight is RevealPreflight.Unavailable -> "请先把完整的文件保存到手机上"
        state.action == ScreenAction.REVEAL && (state.revealPreflight as? RevealPreflight.Valid)?.inspection?.confidence == LegacyConfidence.STRUCTURE_ONLY -> "普通文件也可能被识别为旧版文件，请确认来源并另存一份"
        state.action == ScreenAction.REVEAL && state.outputMode == OutputMode.IN_PLACE && state.access == AccessCapability.IN_PLACE_READY -> "还原会改写原件，请先保留一份副本"
        state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.NotRequested -> "选择旧版文件后会自动检查"
        state.outputMode == OutputMode.SAVE_AS -> "另存一份，保留原件"
        else -> "只改变文件外观，内容不会加密"
    }
    val isError = state.access is AccessCapability.UNAVAILABLE || state.revealPreflight == RevealPreflight.Invalid || state.revealPreflight is RevealPreflight.Unavailable
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm), verticalAlignment = Alignment.Top) {
        Icon(if (isError) Icons.Default.WarningAmber else Icons.Default.Info, contentDescription = null, tint = if (isError) ApateColors.Error else ApateColors.TextAccent, modifier = Modifier.size(18.dp))
        Text(text, style = ApateTypography.chineseBody, color = if (isError) ApateColors.Error else ApateColors.TextSecondary)
    }
}

@Composable
private fun OutputNameAndPrivacyNotice(state: ApateUiState) {
    val suggestedName = ApateUiRules.suggestedOutputName(
        action = state.action,
        sourceDisplayName = state.source?.document?.displayName,
        maskChoice = state.maskChoice,
        customMaskDisplayName = state.customMask?.document?.displayName,
        outputMode = state.outputMode,
    )
    val sourceDisplayName = state.source?.document?.displayName
    val isDeferredReveal = state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.Deferred
    val outputNameText = ApateUiRules.outputNameNoticeText(
        hasSource = state.source != null,
        sourceDisplayName = sourceDisplayName,
        access = state.access,
        outputMode = state.outputMode,
        suggestedName = suggestedName,
    )
    val exposeOriginalName = ApateUiRules.disguiseNameMayExposeOriginal(
        action = state.action,
        sourceDisplayName = sourceDisplayName,
        outputDisplayName = suggestedName,
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(ApateShapes.control)
            .background(ApateColors.Control.copy(alpha = 0.36f))
            .border(1.dp, ApateColors.BorderSubtle, ApateShapes.control)
            .padding(horizontal = ApateSpacing.md, vertical = ApateSpacing.sm)
            .testTag("apate_privacy_notice"),
        verticalArrangement = Arrangement.spacedBy(ApateSpacing.xs),
    ) {
        Text("用网盘或聊天软件传文件时，务必选择原件传输", style = ApateTypography.chineseBody, color = ApateColors.TextAccent)
        if (isDeferredReveal) {
            Text(
                "另存时才能检查文件。普通文件也可能被误认，请先确认来源",
                style = ApateTypography.chineseBody.copy(fontSize = 12.sp),
                color = ApateColors.TextAccent,
            )
        }
        if (outputNameText != null) {
            Text(outputNameText, style = ApateTypography.chineseBody.copy(fontSize = 12.sp), color = ApateColors.TextSecondary)
        }
        if (exposeOriginalName) {
            Text(
                "文件名里还有原名，想隐藏它可以在另存时改名",
                style = ApateTypography.chineseBody.copy(fontSize = 12.sp),
                color = ApateColors.TextAccent,
            )
        }
        Text(
            "旧版文件没有加密，任何人都能还原",
            style = ApateTypography.chineseBody.copy(fontSize = 12.sp),
            color = ApateColors.TextMuted,
        )
        Text(
            "文件在本机处理。网盘可能自动同步原件和还原后的内容",
            style = ApateTypography.chineseBody.copy(fontSize = 12.sp),
            color = ApateColors.TextMuted,
        )
    }
}

private enum class PrimaryCtaVisual {
    IDLE,
    PROCESSING,
    SUCCESS,
    ERROR,
}

private data class PrimaryCtaPresentation(
    val visual: PrimaryCtaVisual,
    val label: String,
    val contentDescription: String,
    val stateDescription: String,
    val enabled: Boolean,
    val gradient: List<Color>,
)

private fun primaryCtaPresentation(state: ApateUiState, controlsEnabled: Boolean): PrimaryCtaPresentation {
    val actionName = if (state.action == ScreenAction.DISGUISE) "伪装" else "还原"
    val startLabel = "开始$actionName"
    val disabledGradient = listOf(ApateColors.DisabledActionStart, ApateColors.DisabledAction, ApateColors.DisabledActionEnd)
    return when (state.operation) {
        OperationUiState.Idle -> {
            val startEnabled = controlsEnabled && canStartFromUi(state)
            PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.IDLE,
                label = startLabel,
                contentDescription = startLabel,
                stateDescription = if (startEnabled) "可用" else "不可用",
                enabled = startEnabled,
                gradient = if (startEnabled) listOf(ApateColors.DeepAction, ApateColors.Primary, ApateColors.Bright) else disabledGradient,
            )
        }
        is OperationUiState.Processing -> PrimaryCtaPresentation(
            visual = PrimaryCtaVisual.PROCESSING,
            label = "正在处理…",
            // Keep the stable action description while stateDescription announces busy status.
            contentDescription = startLabel,
            stateDescription = "正在处理",
            enabled = false,
            gradient = disabledGradient,
        )
        is OperationUiState.Success -> when {
            state.operation.contentCommitted && state.operation.isRecovery -> PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.SUCCESS,
                label = "文件恢复处理完成",
                contentDescription = "文件恢复处理完成",
                stateDescription = "恢复已完成",
                enabled = false,
                gradient = listOf(ApateColors.Success, ApateColors.Success, ApateColors.Bright),
            )
            state.operation.contentCommitted -> PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.SUCCESS,
                label = "已$actionName",
                contentDescription = "已$actionName",
                stateDescription = "操作成功",
                enabled = false,
                gradient = listOf(ApateColors.Success, ApateColors.Success, ApateColors.Bright),
            )
            state.recoveryState !is RecoveryState.None -> PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.IDLE,
                label = "请先完成恢复",
                contentDescription = "请先完成恢复",
                stateDescription = "不可用",
                enabled = false,
                gradient = disabledGradient,
            )
            else -> PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.IDLE,
                label = "恢复已处理",
                contentDescription = "恢复已处理",
                stateDescription = "未写入新文件",
                enabled = false,
                gradient = disabledGradient,
            )
        }
        is OperationUiState.Error -> {
            val retryLabel = "重试$actionName"
            val retryEnabled = controlsEnabled && !state.operation.recoveryAvailable && canStartFromUi(state)
            PrimaryCtaPresentation(
                visual = PrimaryCtaVisual.ERROR,
                label = retryLabel,
                contentDescription = retryLabel,
                stateDescription = if (retryEnabled) "可重试" else "不可用",
                enabled = retryEnabled,
                gradient = if (retryEnabled) {
                    listOf(ApateColors.Error.copy(alpha = 0.76f), ApateColors.Error.copy(alpha = 0.9f), ApateColors.Error)
                } else {
                    disabledGradient
                },
            )
        }
    }
}

@Composable
private fun PrimaryOperationButton(state: ApateUiState, controlsEnabled: Boolean, onStart: () -> Unit) {
    val presentation = primaryCtaPresentation(state, controlsEnabled)
    val gradientStart = animateColorAsState(presentation.gradient[0], tween(220), label = "primaryCtaStart")
    val gradientCenter = animateColorAsState(presentation.gradient[1], tween(220), label = "primaryCtaCenter")
    val gradientEnd = animateColorAsState(presentation.gradient[2], tween(220), label = "primaryCtaEnd")
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(66.dp)
            .clip(ApateShapes.pill)
            .background(Brush.horizontalGradient(listOf(gradientStart.value, gradientCenter.value, gradientEnd.value)))
            .clickable(
                enabled = presentation.enabled,
                role = Role.Button,
                onClick = onStart,
            )
            .testTag("apate_primary_action")
            .semantics {
                role = Role.Button
                contentDescription = presentation.contentDescription
                stateDescription = presentation.stateDescription
                if (!presentation.enabled) disabled()
            },
        contentAlignment = Alignment.Center,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
        ) {
            if (presentation.visual == PrimaryCtaVisual.PROCESSING) {
                CircularProgressIndicator(
                    modifier = Modifier.size(21.dp),
                    color = ApateColors.TextSecondary,
                    strokeWidth = 2.dp,
                )
                Spacer(Modifier.width(ApateSpacing.sm))
            } else if (presentation.visual == PrimaryCtaVisual.SUCCESS) {
                Icon(Icons.Default.Check, contentDescription = null, tint = ApateColors.TextPrimary, modifier = Modifier.size(21.dp))
                Spacer(Modifier.width(ApateSpacing.sm))
            }
            Text(
                presentation.label,
                style = ApateTypography.primaryAction,
                color = if (presentation.enabled || presentation.visual == PrimaryCtaVisual.SUCCESS) {
                    ApateColors.TextPrimary
                } else {
                    ApateColors.TextSecondary
                },
            )
        }
    }
}

private fun canStartFromUi(state: ApateUiState): Boolean {
    if (state.source == null || state.operation is OperationUiState.Processing) return false
    if (state.recoveryState !is RecoveryState.None) return false
    if (state.access == AccessCapability.UNKNOWN || state.access is AccessCapability.UNAVAILABLE) return false
    if (state.access is AccessCapability.READ_ONLY || state.access is AccessCapability.SAVE_AS_ONLY) {
        if (state.outputMode != OutputMode.SAVE_AS) return false
    }
    return if (state.action == ScreenAction.DISGUISE) {
        state.maskChoice != MaskChoice.CUSTOM || state.customMask != null
    } else {
        ApateUiRules.canStartReveal(state.access, state.outputMode, state.revealPreflight)
    }
}

@Composable
private fun OperationStatusSurface(operation: OperationUiState, recoveryState: RecoveryState, onOpenFile: (Uri) -> Unit) {
    when (operation) {
        OperationUiState.Idle -> Unit
        is OperationUiState.Processing -> Unit
        is OperationUiState.Success -> SuccessSurface(operation, recoveryState, onOpenFile)
        is OperationUiState.Error -> ErrorSurface(operation)
    }
}

@Composable
private fun SuccessSurface(operation: OperationUiState.Success, recoveryState: RecoveryState, onOpenFile: (Uri) -> Unit) {
    val recoveryStillPending = !operation.contentCommitted && recoveryState is RecoveryState.Pending
    val recoveryBlocked = !operation.contentCommitted && recoveryState !is RecoveryState.None
    val titleText = when {
        operation.contentCommitted && operation.isRecovery -> "文件恢复处理完成"
        operation.contentCommitted -> "内容处理完成"
        recoveryStillPending -> "已找到上次的记录，请继续恢复"
        recoveryBlocked -> "请先查看恢复提示"
        else -> "恢复操作完成"
    }
    val semanticsLabel = when {
        operation.contentCommitted && operation.isRecovery -> "文件恢复处理完成"
        operation.contentCommitted -> "操作成功"
        recoveryStillPending -> "恢复记录已更新，请继续恢复"
        recoveryBlocked -> "恢复状态尚未完成"
        else -> "恢复操作完成"
    }
    val detailNameText = ApateUiRules.successDisplayNameText(
        outputDisplayName = operation.outputDisplayName,
        contentCommitted = operation.contentCommitted,
        recoveryState = recoveryState,
    )
    val hasExplicitName = !operation.outputDisplayName.isNullOrBlank()
    Surface(
        modifier = Modifier.fillMaxWidth().testTag("apate_operation_result").semantics { contentDescription = semanticsLabel },
        shape = ApateShapes.control,
        color = if (operation.contentCommitted) ApateColors.Success.copy(alpha = 0.58f) else ApateColors.Control,
        border = BorderStroke(1.dp, if (operation.contentCommitted) ApateColors.TextAccent.copy(alpha = 0.42f) else ApateColors.BorderAccent),
    ) {
        Column(Modifier.padding(ApateSpacing.lg), verticalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                Icon(if (recoveryBlocked) Icons.Default.Info else Icons.Default.Check, contentDescription = null, tint = ApateColors.TextPrimary)
                Text(titleText, style = MaterialTheme.typography.titleMedium)
            }
            Text(detailNameText, style = ApateTypography.fileTitle.copy(fontSize = 18.sp))
            if (!operation.contentCommitted && recoveryStillPending && hasExplicitName) {
                Text("还没写入新文件，请在上方继续恢复", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
            } else if (!operation.contentCommitted && !recoveryBlocked && hasExplicitName) {
                Text("没有生成新文件", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
            }
            if (operation.renamePending) Text("内容已保存，稍后可以再改名", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
            if (operation.contentCommitted || !recoveryBlocked) {
                OutlinedButton(onClick = { onOpenFile(operation.outputUri) }, modifier = Modifier.height(48.dp), shape = ApateShapes.pill, border = BorderStroke(1.dp, ApateColors.TextAccent)) {
                    Icon(Icons.AutoMirrored.Filled.Launch, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(ApateSpacing.xs))
                    Text("打开文件", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                }
            }
        }
    }
}

private fun legacyReason(operation: OperationUiState.Error) = when (operation.error.code) {
    PERMISSION_DENIED -> "请重新选择原件，允许 Velune 访问"
    SAVE_AS_REQUIRED, RANDOM_ACCESS_UNSUPPORTED -> "请另选保存位置，避开原件和封面"
    INSUFFICIENT_SPACE -> "请腾出一些空间再试"
    INVALID_LEGACY_FORMAT -> "请换用完整的旧版文件"
    READ_WRITE_FAILURE, STORAGE_UNAVAILABLE -> "请检查文件和保存位置，再试一次"
    VERIFICATION_FAILURE, OUTPUT_VERIFICATION_UNAVAILABLE -> "文件核对没通过，请保留原件再试"
    RENAME_PENDING -> "文件已保存，稍后可以再改名"
    JOURNAL_UNAVAILABLE, RECOVERY_PENDING -> "请先查看上次的操作"
    RECOVERY_STATE_MISMATCH -> "请重新选择上次的原件"
    BUSY -> "请等上次的操作完成"
    CUSTOM_MASK_REQUIRED -> "请先选一个封面"
}

@Composable
private fun ErrorSurface(operation: OperationUiState.Error) {
    Surface(
        modifier = Modifier.fillMaxWidth().testTag("apate_operation_result"),
        shape = ApateShapes.control,
        color = ApateColors.Error.copy(alpha = 0.2f),
        border = BorderStroke(1.dp, ApateColors.Error.copy(alpha = 0.62f)),
    ) {
        Column(Modifier.padding(ApateSpacing.lg), verticalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                Icon(Icons.Default.ErrorOutline, contentDescription = null, tint = ApateColors.Error)
                Text("未完成", style = MaterialTheme.typography.titleMedium, color = ApateColors.TextPrimary)
            }
            Text(legacyReason(operation), style = ApateTypography.chineseBody, color = ApateColors.TextPrimary)
            if (operation.recoveryAvailable) Text("请先恢复上次的操作", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
            if (operation.outputUri != null) Text("请检查刚保存的文件，确认完整后再使用", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
        }
    }
}

@Composable
private fun RecoverySurface(state: RecoveryState, enabled: Boolean, onRecover: (RecoveryAction) -> Unit, onChooseRecoverySource: () -> Unit) {
    when (state) {
        RecoveryState.Checking -> RecoveryCheckingSurface()
        RecoveryState.None -> Unit
        is RecoveryState.Pending -> RecoveryPendingSurface(state.summary, enabled, onRecover, onChooseRecoverySource)
        is RecoveryState.Unavailable -> RecoveryUnavailableSurface(state.error)
    }
}

@Composable
private fun RecoveryCheckingSurface() {
    Surface(modifier = Modifier.fillMaxWidth(), shape = ApateShapes.control, color = ApateColors.Control, border = BorderStroke(1.dp, ApateColors.BorderSubtle)) {
        Row(Modifier.padding(ApateSpacing.lg), verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = ApateColors.TextAccent)
            Spacer(Modifier.width(ApateSpacing.sm))
            Text("正在检查上次的操作", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
        }
    }
}

@Composable
private fun RecoveryPendingSurface(recovery: RecoverySummary, enabled: Boolean, onRecover: (RecoveryAction) -> Unit, onChooseRecoverySource: () -> Unit) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = ApateShapes.panel, color = ApateColors.Control, border = BorderStroke(1.dp, ApateColors.BorderAccent)) {
        Column(Modifier.padding(ApateSpacing.xl), verticalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                Icon(Icons.Default.WarningAmber, contentDescription = null, tint = ApateColors.TextAccent)
                Text("上次的操作还没完成", style = ApateTypography.chineseHeading.copy(fontSize = 18.sp))
            }
            Text(if (recovery.phase == JournalPhase.RENAME_PENDING) "内容已保存，还差改名" else "请保留原件，选择接下来怎么做", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
            if (recovery.permissionLost) {
                Text("请重新选择上次的原件，核对后再继续", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
                OutlinedButton(onClick = onChooseRecoverySource, enabled = enabled, modifier = Modifier.height(48.dp), shape = ApateShapes.pill, border = BorderStroke(1.dp, ApateColors.BorderAccent)) {
                    Text("重新选择文件", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                if (recovery.phase == JournalPhase.RECOVERY_DURABLE) {
                    OutlinedButton(onClick = { onRecover(RecoveryAction.ROLLBACK) }, enabled = enabled, modifier = Modifier.height(48.dp), shape = ApateShapes.pill) {
                        Text("撤销更改", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                    }
                    if (recovery.canContinue) {
                        Button(onClick = { onRecover(RecoveryAction.CONTINUE) }, enabled = enabled, modifier = Modifier.height(48.dp), shape = ApateShapes.pill) {
                            Text(if (recovery.kind.name == "REVEAL") "继续还原" else "继续伪装", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                        }
                    }
                } else {
                    Button(onClick = { onRecover(recovery.defaultAction) }, enabled = enabled, modifier = Modifier.height(48.dp), shape = ApateShapes.pill) {
                        Text("继续恢复", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                    }
                    if (recovery.phase == JournalPhase.RENAME_PENDING) {
                        OutlinedButton(onClick = { onRecover(RecoveryAction.ACCEPT_CURRENT_NAME) }, enabled = enabled, modifier = Modifier.height(48.dp), shape = ApateShapes.pill) {
                            Text("保留当前文件名", style = ApateTypography.primaryAction.copy(fontSize = 14.sp))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RecoveryUnavailableSurface(error: OperationError) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = ApateShapes.panel, color = ApateColors.Error.copy(alpha = 0.2f), border = BorderStroke(1.dp, ApateColors.Error.copy(alpha = 0.62f))) {
        Column(Modifier.padding(ApateSpacing.xl), verticalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                Icon(Icons.Default.ErrorOutline, contentDescription = null, tint = ApateColors.Error)
                Text("暂时读不到上次的记录", style = ApateTypography.chineseHeading.copy(fontSize = 18.sp))
            }
            Text("请保留原件，重新打开 Velune 后再试", style = ApateTypography.chineseBody, color = ApateColors.TextPrimary)
            Text("请先别删除应用或清除应用数据", style = ApateTypography.chineseBody, color = ApateColors.TextSecondary)
        }
    }
}

@Composable
private fun ConfirmationDialog(state: ApateUiState, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    if (!state.showConfirmation) return
    val isStructureOnly = state.action == ScreenAction.REVEAL &&
        (state.revealPreflight as? RevealPreflight.Valid)?.inspection?.confidence == LegacyConfidence.STRUCTURE_ONLY
    val isDeferredReveal = state.action == ScreenAction.REVEAL && state.revealPreflight == RevealPreflight.Deferred
    val suggestedName = ApateUiRules.suggestedOutputName(
        action = state.action,
        sourceDisplayName = state.source?.document?.displayName,
        maskChoice = state.maskChoice,
        customMaskDisplayName = state.customMask?.document?.displayName,
        outputMode = state.outputMode,
    )
    val text = when {
        isDeferredReveal -> "另存时会检查整个文件，原件保持不变"
        isStructureOnly && state.outputMode == OutputMode.IN_PLACE ->
            "这也可能是普通文件。继续会改写原件，请先确认来源并保留副本"
        isStructureOnly ->
            "这也可能是普通文件。请确认来源，另存时避开原件"
        state.action == ScreenAction.REVEAL && state.outputMode == OutputMode.IN_PLACE -> "请确认这是旧版文件，还原会改写原件"
        state.action == ScreenAction.REVEAL -> "请确认这是旧版文件，另存后会保留原件"
        state.outputMode == OutputMode.SAVE_AS -> "另存一份，保留原件"
        else -> "将直接修改原件，请先保留一份副本"
    }
    val extraText = when {
        isDeferredReveal ->
            "另存时才能检查文件。普通文件也可能被误认，请先确认来源\n" +
                "建议保存为 ${suggestedName ?: "Velune"}，另存时请避开原件。" +
                "旧版文件没有加密，网盘可能同步还原后的内容"
        state.outputMode == OutputMode.SAVE_AS && suggestedName != null ->
            "建议保存为 $suggestedName，另存时请避开原件。"
        else -> null
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("确认操作", style = ApateTypography.chineseHeading.copy(fontSize = 19.sp)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(ApateSpacing.sm)) {
                Text(text, style = ApateTypography.chineseBody)
                if (extraText != null) {
                    Text(extraText, style = ApateTypography.chineseBody.copy(fontSize = 12.sp))
                }
            }
        },
        confirmButton = { Button(onClick = onConfirm, shape = ApateShapes.pill, modifier = Modifier.height(48.dp)) { Text("确认", style = ApateTypography.primaryAction.copy(fontSize = 15.sp)) } },
        dismissButton = { TextButton(onClick = onDismiss, modifier = Modifier.height(48.dp)) { Text("取消", style = ApateTypography.primaryAction.copy(fontSize = 15.sp)) } },
        containerColor = ApateColors.PanelStrong,
        titleContentColor = ApateColors.TextPrimary,
        textContentColor = ApateColors.TextSecondary,
    )
}

private fun formatByteSize(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "${bytes / 1024} KiB"
    else -> "${bytes / (1024 * 1024)} MiB"
}
