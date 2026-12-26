package com.apate.android.ui

import android.net.Uri
import com.apate.android.core.LegacyInspection
import com.apate.android.operation.OperationError
import com.apate.android.operation.OperationProgress
import com.apate.android.operation.OutputMode
import com.apate.android.operation.RecoverySummary
import com.apate.android.storage.AccessCapability
import com.apate.android.storage.DocumentInfo

enum class ScreenAction {
    DISGUISE,
    REVEAL,
}

enum class MaskChoice {
    ONE_KEY,
    JPG,
    MOV,
    MP4,
    EXE,
    CUSTOM,
}

data class SelectedDocument(val document: DocumentInfo) {
    val displayName: String
        get() = document.displayName ?: "未命名文件"
}

sealed interface OperationUiState {
    data object Idle : OperationUiState
    data class Processing(val progress: OperationProgress? = null) : OperationUiState
    data class Success(
        val outputUri: Uri,
        val outputDisplayName: String?,
        val contentCommitted: Boolean,
        val renamePending: Boolean,
        val isRecovery: Boolean = false,
    ) : OperationUiState
    data class Error(
        val error: OperationError,
        val recoveryAvailable: Boolean,
        val outputUri: Uri? = null,
    ) : OperationUiState
}

/** Explicit startup/recovery loading state. Normal operations are safe only in [None]. */
sealed interface RecoveryState {
    data object Checking : RecoveryState
    data object None : RecoveryState
    data class Pending(val summary: RecoverySummary) : RecoveryState
    data class Unavailable(val error: OperationError) : RecoveryState
}

/** Result of the non-destructive Reveal precheck. */
sealed interface RevealPreflight {
    data object NotRequested : RevealPreflight
    data object Checking : RevealPreflight
    data class Valid(val inspection: LegacyInspection) : RevealPreflight
    data object Deferred : RevealPreflight
    data object Invalid : RevealPreflight
    data class Unavailable(val error: OperationError) : RevealPreflight
}

/** Keeps non-seekable Save As sources out of direct random-access inspection. */
internal object RevealPreflightPolicy {
    fun resolve(
        access: AccessCapability,
        inspectInPlaceSource: () -> RevealPreflight,
    ): RevealPreflight {
        if (access is AccessCapability.UNAVAILABLE) {
            return RevealPreflight.Unavailable(
                OperationError(com.apate.android.operation.OperationErrorCode.PERMISSION_DENIED, access.reason),
            )
        }
        return if (access == AccessCapability.IN_PLACE_READY) {
            inspectInPlaceSource()
        } else {
            RevealPreflight.Deferred
        }
    }
}

/** Android-free UI safety rules shared by ViewModel and composables. */
internal object ApateUiRules {
    fun normalOperationsAllowed(recoveryState: RecoveryState): Boolean = recoveryState is RecoveryState.None

    fun canExecuteInPlace(
        action: ScreenAction,
        access: AccessCapability,
        revealPreflight: RevealPreflight,
    ): Boolean = access is AccessCapability.IN_PLACE_READY &&
        (action != ScreenAction.REVEAL || revealPreflight is RevealPreflight.Valid)

    fun canStartReveal(
        access: AccessCapability,
        outputMode: OutputMode,
        revealPreflight: RevealPreflight,
    ): Boolean {
        if (access == AccessCapability.UNKNOWN || access is AccessCapability.UNAVAILABLE) return false
        return when (revealPreflight) {
            is RevealPreflight.Valid -> outputMode == OutputMode.SAVE_AS || access is AccessCapability.IN_PLACE_READY
            RevealPreflight.Deferred -> outputMode == OutputMode.SAVE_AS
            RevealPreflight.NotRequested,
            RevealPreflight.Checking,
            RevealPreflight.Invalid,
            is RevealPreflight.Unavailable -> false
        }
    }

    fun requiresRevealConfirmation(
        outputMode: OutputMode,
        revealPreflight: RevealPreflight,
    ): Boolean = when (revealPreflight) {
        RevealPreflight.Deferred -> true
        is RevealPreflight.Valid ->
            revealPreflight.inspection.confidence == com.apate.android.core.LegacyConfidence.STRUCTURE_ONLY ||
                outputMode == OutputMode.IN_PLACE
        else -> false
    }

    fun suggestedOutputName(
        action: ScreenAction,
        sourceDisplayName: String?,
        maskChoice: MaskChoice,
        customMaskDisplayName: String?,
        outputMode: OutputMode,
    ): String? {
        val name = sourceDisplayName ?: if (outputMode == OutputMode.SAVE_AS) "Velune" else return null
        return if (action == ScreenAction.REVEAL) {
            val dot = name.lastIndexOf('.')
            if (dot > 0) name.substring(0, dot) else "$name.restored"
        } else {
            val extension = when (maskChoice) {
                MaskChoice.ONE_KEY, MaskChoice.MP4 -> ".mp4"
                MaskChoice.JPG -> ".jpg"
                MaskChoice.MOV -> ".mov"
                MaskChoice.EXE -> ".exe"
                MaskChoice.CUSTOM -> customExtension(customMaskDisplayName)
                    ?: if (outputMode == OutputMode.SAVE_AS) ".disguised" else ""
            }
            name + extension
        }
    }

    fun customExtension(name: String?): String? {
        val dot = name?.lastIndexOf('.') ?: return null
        return if (dot > 0 && dot < name.length) name.substring(dot) else null
    }

    fun disguiseNameMayExposeOriginal(
        action: ScreenAction,
        sourceDisplayName: String?,
        outputDisplayName: String?,
    ): Boolean {
        if (action != ScreenAction.DISGUISE) return false
        if (sourceDisplayName.isNullOrBlank() || outputDisplayName.isNullOrBlank()) return false
        return outputDisplayName.contains(sourceDisplayName, ignoreCase = true)
    }

    fun outputNameNoticeText(
        hasSource: Boolean,
        sourceDisplayName: String?,
        access: AccessCapability,
        outputMode: OutputMode,
        suggestedName: String?,
    ): String? = when {
        !hasSource -> null
        access is AccessCapability.UNAVAILABLE ->
            "当前文件暂不可用，无法执行处理；请检查文件是否还在原来的位置"
        access is AccessCapability.SAVE_AS_ONLY || access is AccessCapability.READ_ONLY ->
            if (outputMode == OutputMode.SAVE_AS) {
                "建议保存为 ${suggestedName ?: "Velune"}，另存时请避开原件"
            } else {
                "请选「另存为」，原件会保留"
            }
        access == AccessCapability.UNKNOWN ->
            "正在确认保存方式和文件名"
        outputMode == OutputMode.SAVE_AS ->
            "建议保存为 ${suggestedName ?: "Velune"}，另存时请避开原件"
        suggestedName != null && suggestedName != sourceDisplayName ->
            "将改写原件，并尝试改名为 $suggestedName"
        else ->
            "将改写原件，文件名可能保持不变"
    }

    fun successDisplayNameText(
        outputDisplayName: String?,
        contentCommitted: Boolean,
        recoveryState: RecoveryState,
    ): String {
        val nonBlankName = outputDisplayName?.takeIf { it.isNotBlank() }
        if (nonBlankName != null) return nonBlankName
        return when {
            contentCommitted -> "文件已保存，请到保存位置查看"
            recoveryState is RecoveryState.Pending -> "已找到原件，请继续恢复，还没写入新文件"
            recoveryState is RecoveryState.Unavailable || recoveryState is RecoveryState.Checking ->
                "还没写入新文件，请先查看上方提示"
            else -> "上次的操作已撤销，没有写入新文件"
        }
    }
}

data class ApateUiState(
    val action: ScreenAction = ScreenAction.DISGUISE,
    val source: SelectedDocument? = null,
    val maskChoice: MaskChoice = MaskChoice.ONE_KEY,
    val customMask: SelectedDocument? = null,
    val access: AccessCapability = AccessCapability.UNKNOWN,
    val outputMode: OutputMode = OutputMode.IN_PLACE,
    val revealPreflight: RevealPreflight = RevealPreflight.NotRequested,
    val confirmationRequired: Boolean = false,
    val showConfirmation: Boolean = false,
    val operation: OperationUiState = OperationUiState.Idle,
    val recoveryState: RecoveryState = RecoveryState.Checking,
)

sealed interface UiEvent {
    data object PickSource : UiEvent
    data object PickCustomMask : UiEvent
    data object PickRecoverySource : UiEvent
    data class CreateOutput(val suggestedName: String) : UiEvent
    data class OpenFile(val uri: Uri) : UiEvent
}
