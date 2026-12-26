package com.apate.android.ui

import android.net.Uri
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performClick
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.Density
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.apate.android.operation.OperationError
import com.apate.android.operation.OperationErrorCode
import com.apate.android.operation.OperationProgress
import com.apate.android.operation.RecoveryAction
import com.apate.android.operation.RecoverySummary
import com.apate.android.core.BuiltInMask
import com.apate.android.core.LegacyApateCodec
import com.apate.android.core.LegacyConfidence
import com.apate.android.core.LegacyInspection
import com.apate.android.core.RandomAccessFileHandle
import com.apate.android.core.RandomAccessReader
import com.apate.android.core.SequentialOutput
import com.apate.android.core.UnexpectedEof
import com.apate.android.core.WriteFailure
import com.apate.android.operation.JournalPhase
import com.apate.android.operation.OperationCoordinator
import com.apate.android.operation.OperationJournal
import com.apate.android.operation.OperationJournalStore
import com.apate.android.operation.OperationKind
import com.apate.android.operation.RecoveryCoordinator
import com.apate.android.storage.AccessCapability
import com.apate.android.storage.DocumentGateway
import com.apate.android.storage.DocumentInfo
import com.apate.android.storage.MaskReference
import com.apate.android.storage.MaskSource
import com.apate.android.storage.OpenedMask
import com.apate.android.storage.StagedFile
import com.apate.android.storage.StagingInputStore
import kotlinx.coroutines.sync.Mutex
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ApateScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    private var renderedState: MutableState<ApateUiState>? = null

    @Test
    fun outputPreferenceIsReversibleWithoutASelectedFile() {
        val localState = mutableStateOf(ApateUiState(recoveryState = RecoveryState.None))
        composeRule.setContent {
            com.apate.android.ui.theme.ApateTheme {
                ApateScreen(
                    state = localState.value,
                    onActionChanged = {},
                    onChooseSource = {},
                    onChooseCustomMask = {},
                    onMaskChoiceChanged = {},
                    onOutputModeChanged = { mode -> localState.value = localState.value.copy(outputMode = mode) },
                    onStart = {},
                    onConfirm = {},
                    onDismissConfirmation = {},
                    onRecover = {},
                    onChooseRecoverySource = {},
                    onOpenFile = {},
                )
            }
        }

        composeRule.onNodeWithTag("apate_output_save_as").performScrollTo().performClick().assertIsSelected()
        composeRule.onNodeWithTag("apate_output_in_place").performClick().assertIsSelected()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()
    }

    @Test
    fun emptySelectedSaveAsCustomBusySuccessErrorAndRecoveryStatesAreVisible() {
        render(ApateUiState())
        composeRule.onNodeWithText("还没选文件").assertIsDisplayed()

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.SAVE_AS_ONLY("不支持随机访问"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
            ),
        )
        composeRule.onNodeWithText("source.bin").assertIsDisplayed()
        composeRule.onNodeWithText("请另存一份，大文件需要一些时间").assertIsDisplayed()

        render(
            ApateUiState(
                source = selected(),
                maskChoice = MaskChoice.CUSTOM,
                access = AccessCapability.IN_PLACE_READY,
            ),
        )
        composeRule.onNodeWithText("还没选封面").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                operation = OperationUiState.Processing(OperationProgress("写入面具", 1, 4)),
            ),
        )
        composeRule.onNodeWithText("正在添加封面").assertIsDisplayed()
        composeRule.onNodeWithText("25%").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertDoesNotExist()

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                operation = OperationUiState.Success(Uri.parse("content://test/out"), "out.jpg", true, false),
            ),
        )
        composeRule.onNodeWithText("内容处理完成").performScrollTo().assertIsDisplayed()

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                operation = OperationUiState.Error(OperationError(OperationErrorCode.VERIFICATION_FAILURE, "文件核对没通过，请保留原件再试"), false),
            ),
        )
        composeRule.onNode(hasText("文件核对没通过，请保留原件再试") and hasAnyAncestor(isDialog())).assertIsDisplayed()
        composeRule.onNodeWithText("知道了").performClick()
        composeRule.onNodeWithText("文件核对没通过，请保留原件再试").performScrollTo().assertIsDisplayed()

        render(
            ApateUiState(
                source = selected(),
                recoveryState = RecoveryState.Pending(
                    RecoverySummary(
                        operationIdPrefix = "abcdef12",
                        kind = com.apate.android.operation.OperationKind.DISGUISE,
                        phase = com.apate.android.operation.JournalPhase.RECOVERY_DURABLE,
                        canContinue = true,
                        defaultAction = RecoveryAction.ROLLBACK,
                    ),
                ),
            ),
        )
        composeRule.onNodeWithText("上次的操作还没完成").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("撤销更改").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()
    }

    @Test
    fun unavailableRecoveryBlocksNormalCtaAndDeferredRevealAllowsConfirmedSaveAsOnly() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.Unavailable(
                    OperationError(OperationErrorCode.JOURNAL_UNAVAILABLE, "安全操作记录无法读取"),
                ),
            ),
        )
        composeRule.onNodeWithText("请保留原件，重新打开 Velune 后再试").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()

        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.SAVE_AS_ONLY("需要 staging"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Deferred,
                confirmationRequired = true,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("另存时会检查整个文件，原件保持不变").assertIsDisplayed()
        composeRule.onNodeWithText("原地处理").assertIsEnabled()
        composeRule.onNodeWithContentDescription("开始还原").assertIsEnabled()

        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Invalid,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithContentDescription("开始还原").assertIsNotEnabled()
    }

    @Test
    fun revealShowsOnlyCenteredAutoDetectAndOutputChoiceRemainsReversible() {
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                maskChoice = MaskChoice.JPG,
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Invalid,
                recoveryState = RecoveryState.None,
            ),
        )

        composeRule.mainClock.advanceTimeBy(400)
        composeRule.onNodeWithTag("apate_reveal_auto_detect").assertIsDisplayed()
        composeRule.onNodeWithText("自动识别").assertIsDisplayed()
        composeRule.onNodeWithText("JPG").assertDoesNotExist()
        composeRule.onNodeWithText("MP4").assertDoesNotExist()
        composeRule.onNodeWithText("MOV").assertDoesNotExist()
        composeRule.onNodeWithText("EXE").assertDoesNotExist()
        composeRule.onNodeWithText("自定义").assertDoesNotExist()
        composeRule.onNodeWithTag("apate_output_in_place").assertIsEnabled()
        composeRule.onNodeWithContentDescription("开始还原").assertIsNotEnabled()
    }

    @Test
    fun candidateCStableAnchorsAndSuccessResultAreRendered() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
            ),
        )
        listOf(
            "apate_mode_disguise",
            "apate_mode_reveal",
            "apate_selected_file",
            "apate_format_selector",
            "apate_output_in_place",
            "apate_output_save_as",
            "apate_primary_action",
        ).forEach { tag -> composeRule.onNodeWithTag(tag).assertExists() }
        composeRule.onNodeWithTag("apate_primary_action").performScrollTo().assertIsEnabled().assertIsDisplayed()
        composeRule.onNodeWithTag("apate_cerberus_signature").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText("BUILT BY CERBERUS").assertCountEquals(1)

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(Uri.parse("content://test/out"), "out.mp4", true, true),
            ),
        )
        composeRule.onNodeWithTag("apate_operation_result").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("内容已保存，稍后可以再改名").assertIsDisplayed()
    }

    @Test
    fun readOnlySaveAsKeepsCopyNoticeAllowsPreferenceSwitchAndEnablesSaveAsCta() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.READ_ONLY("Provider 只读"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("原件只读，请另存一份").assertIsDisplayed()
        composeRule.onNodeWithTag("apate_output_in_place").assertIsEnabled()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsEnabled()
    }

    @Test
    fun inPlaceRevealConfirmationUsesPublicCopyOnly() {
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.IN_PLACE,
                revealPreflight = RevealPreflight.Valid(
                    LegacyInspection(
                        disguisedLength = 9,
                        maskLength = 4,
                        originalLength = 1,
                        savedHeadLength = 1,
                        tailStart = 4,
                        confidence = LegacyConfidence.KNOWN_MASK,
                        recognizedMask = BuiltInMask.JPG,
                    ),
                ),
                confirmationRequired = true,
                showConfirmation = true,
                recoveryState = RecoveryState.None,
            ),
        )

        composeRule.onNodeWithText("请确认这是旧版文件，还原会改写原件").assertIsDisplayed()
        composeRule.onAllNodesWithText("Legacy V1", substring = true).assertCountEquals(0)
    }

    @Test
    fun unavailableAccessShowsReasonAndBlocksCta() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.UNAVAILABLE("Provider 已断开"),
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("请重新选择文件").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()
    }

    @Test
    fun revealPreflightCheckingInvalidAndUnavailableStatesBlockCta() {
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Checking,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("正在检查文件").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始还原").assertIsNotEnabled()

        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Invalid,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("没找到旧版内容，请换个文件").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始还原").assertIsNotEnabled()

        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Unavailable(
                    OperationError(OperationErrorCode.READ_WRITE_FAILURE, "读取超时"),
                ),
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("请先把完整的文件保存到手机上").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始还原").assertIsNotEnabled()
    }

    @Test
    fun deferredRevealShowsConfirmationAndAllowsConfirmedSaveAs() {
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.SAVE_AS_ONLY("需要 staging"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Deferred,
                confirmationRequired = true,
                showConfirmation = true,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithContentDescription("开始还原").assertIsEnabled()
        composeRule.onNodeWithText("确认操作").assertIsDisplayed()
        composeRule.onAllNodesWithText("另存时会检查整个文件，原件保持不变")
            .assertCountEquals(2)
    }

    @Test
    fun recoveryCheckingAndPermissionLostPendingRecoveryBlockNormalCta() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.Checking,
            ),
        )
        composeRule.onNodeWithText("正在检查上次的操作").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()

        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.Pending(
                    RecoverySummary(
                        operationIdPrefix = "permission",
                        kind = com.apate.android.operation.OperationKind.DISGUISE,
                        phase = com.apate.android.operation.JournalPhase.RECOVERY_DURABLE,
                        canContinue = true,
                        defaultAction = RecoveryAction.ROLLBACK,
                        permissionLost = true,
                    ),
                ),
            ),
        )
        composeRule.onNodeWithText("请重新选择上次的原件，核对后再继续").assertIsDisplayed()
        composeRule.onNodeWithText("重新选择文件").assertIsDisplayed()
        composeRule.onNodeWithText("继续伪装").assertIsDisplayed()
        composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()
    }

    @Test
    fun operationSuccessMapsCtaAndKeepsResultDetailsForBothActions() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(Uri.parse("content://test/out"), "out.jpg", true, true),
            ),
        )
        composeRule.onNodeWithText("已伪装").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("已伪装").assertIsNotEnabled()
        composeRule.onNodeWithTag("apate_operation_result").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("out.jpg").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("内容已保存，稍后可以再改名").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("打开文件").performScrollTo().assertIsDisplayed()

        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(Uri.parse("content://test/restored"), "restored.bin", true, false),
            ),
        )
        composeRule.onNodeWithText("已还原").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("已还原").assertIsNotEnabled()
    }

    @Test
    fun operationErrorKeepsPartialOutputDetailsAndOffersRetryWhenSafe() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Error(
                    OperationError(OperationErrorCode.VERIFICATION_FAILURE, "文件核对没通过，请保留原件再试"),
                    recoveryAvailable = false,
                    outputUri = Uri.parse("content://test/partial"),
                ),
            ),
        )
        composeRule.onNode(hasText("文件核对没通过，请保留原件再试") and hasAnyAncestor(isDialog())).assertIsDisplayed()
        composeRule.onNodeWithText("知道了").performClick()
        composeRule.onNodeWithText("文件核对没通过，请保留原件再试").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("请检查刚保存的文件，确认完整后再使用").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("重试伪装").performScrollTo().assertIsEnabled()
    }

    @Test
    fun primaryActionRemainsReachableAtLargeFontScale() {
        val state = ApateUiState(
            source = selected(),
            access = AccessCapability.IN_PLACE_READY,
            recoveryState = RecoveryState.None,
        )
        composeRule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(density = 1f, fontScale = 1.3f)) {
                com.apate.android.ui.theme.ApateTheme {
                    ApateScreen(
                        state = state,
                        onActionChanged = {},
                        onChooseSource = {},
                        onChooseCustomMask = {},
                        onMaskChoiceChanged = {},
                        onOutputModeChanged = {},
                        onStart = {},
                        onConfirm = {},
                        onDismissConfirmation = {},
                        onRecover = {},
                        onChooseRecoverySource = {},
                        onOpenFile = {},
                    )
                }
            }
        }
        composeRule.onNodeWithTag("apate_primary_action").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun sameSourceErrorOmitsDeleteOutputSuggestionAndAllowsRetry() {
        render(
            ApateUiState(
                source = selected(),
                access = AccessCapability.SAVE_AS_ONLY("需要另存"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Error(
                    OperationError(OperationErrorCode.SAVE_AS_REQUIRED, "请另选保存位置，避开原件和封面"),
                    recoveryAvailable = false,
                    outputUri = null,
                ),
            ),
        )
        composeRule.onNode(hasText("请另选保存位置，避开原件和封面") and hasAnyAncestor(isDialog())).assertIsDisplayed()
        composeRule.onNodeWithText("知道了").performClick()
        composeRule.onNodeWithText("请另选保存位置，避开原件和封面").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("请检查刚保存的文件，确认完整后再使用").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("重试伪装").performScrollTo().assertIsEnabled()
    }

    @Test
    fun saveAsSuccessShowsActualRenamedNameAndUnavailableFallbackWithoutSourceName() {
        val origin = SelectedDocument(DocumentInfo(Uri.parse("content://test/orig"), "orig.bin", 10, "内容提供方"))
        render(
            ApateUiState(
                source = origin,
                access = AccessCapability.SAVE_AS_ONLY("需要另存"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(
                    outputUri = Uri.parse("content://test/out-renamed"),
                    outputDisplayName = "renamed (1).mp4",
                    contentCommitted = true,
                    renamePending = false,
                ),
            ),
        )
        composeRule.onNodeWithTag("apate_operation_result").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("renamed (1).mp4").performScrollTo().assertIsDisplayed()
        composeRule.onNode(hasText("orig.bin") and hasAnyAncestor(hasTestTag("apate_operation_result"))).assertDoesNotExist()

        render(
            ApateUiState(
                source = origin,
                access = AccessCapability.SAVE_AS_ONLY("需要另存"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(
                    outputUri = Uri.parse("content://test/out-null-name"),
                    outputDisplayName = null,
                    contentCommitted = true,
                    renamePending = false,
                ),
            ),
        )
        composeRule.onNodeWithText("文件已保存，请到保存位置查看").performScrollTo().assertIsDisplayed()
        composeRule.onNode(hasText("orig.bin") and hasAnyAncestor(hasTestTag("apate_operation_result"))).assertDoesNotExist()
    }

    @Test
    fun preOperationNoticesCoverOutputNameExposureV1PrivacyAndCloudSync() {
        render(
            ApateUiState(
                action = ScreenAction.DISGUISE,
                source = selected(),
                maskChoice = MaskChoice.ONE_KEY,
                access = AccessCapability.SAVE_AS_ONLY("需要另存"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithTag("apate_privacy_notice").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("建议保存为 source.bin.mp4，另存时请避开原件")
            .performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("文件名里还有原名，想隐藏它可以在另存时改名")
            .performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("旧版文件没有加密，任何人都能还原")
            .performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("文件在本机处理。网盘可能自动同步原件和还原后的内容")
            .performScrollTo().assertIsDisplayed()

        render(
            ApateUiState(
                action = ScreenAction.DISGUISE,
                source = selected(),
                maskChoice = MaskChoice.JPG,
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.IN_PLACE,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("将改写原件，并尝试改名为 source.bin.jpg")
            .performScrollTo().assertIsDisplayed()
    }

    @Test
    fun structureOnlyRevealNoticeAndConfirmationWarnOfMisidentification() {
        val inspection = LegacyInspection(
            disguisedLength = 12,
            maskLength = 4,
            originalLength = 4,
            savedHeadLength = 4,
            tailStart = 4,
            confidence = LegacyConfidence.STRUCTURE_ONLY,
            recognizedMask = null,
        )
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Valid(inspection),
                confirmationRequired = true,
                showConfirmation = true,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.onNodeWithText("普通文件也可能被识别为旧版文件，请确认来源并另存一份")
            .assertExists()
        composeRule.onNodeWithText("这也可能是普通文件。请确认来源，另存时避开原件")
            .assertIsDisplayed()
    }

    @Test
    fun customMaskSameUriErrorOmitsDeleteSuggestionAndAllowsRetry() {
        render(
            ApateUiState(
                action = ScreenAction.DISGUISE,
                source = selected(),
                maskChoice = MaskChoice.CUSTOM,
                customMask = SelectedDocument(DocumentInfo(Uri.parse("content://test/mask"), "mask.bin", 4, "内容提供方")),
                access = AccessCapability.SAVE_AS_ONLY("需要另存"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Error(
                    OperationError(OperationErrorCode.SAVE_AS_REQUIRED, "请另选保存位置，避开原件和封面"),
                    recoveryAvailable = false,
                    outputUri = null,
                ),
            ),
        )
        composeRule.onNode(hasText("请另选保存位置，避开原件和封面") and hasAnyAncestor(isDialog())).assertIsDisplayed()
        composeRule.onNodeWithText("知道了").performClick()
        composeRule.onNodeWithText("请另选保存位置，避开原件和封面").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("请检查刚保存的文件，确认完整后再使用").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("重试伪装").performScrollTo().assertIsEnabled()
    }

    @Test
    fun pendingRebindAndPreparedRecoveryNeverClaimFileSavedOrCompleted() {
        val pendingSummary = RecoverySummary(
            operationIdPrefix = "rebind01",
            kind = com.apate.android.operation.OperationKind.REVEAL,
            phase = com.apate.android.operation.JournalPhase.TRUNCATING,
            canContinue = false,
            defaultAction = RecoveryAction.RETRY,
        )
        render(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.Pending(pendingSummary),
                operation = OperationUiState.Success(
                    outputUri = Uri.parse("content://test/rebound"),
                    outputDisplayName = null,
                    contentCommitted = false,
                    renamePending = false,
                ),
            ),
        )
        composeRule.onNodeWithText("已找到上次的记录，请继续恢复").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("已找到原件，请继续恢复，还没写入新文件").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("文件已保存，请到保存位置查看").assertDoesNotExist()
        composeRule.onNodeWithText("已还原").assertDoesNotExist()
        composeRule.onNodeWithText("已伪装").assertDoesNotExist()
        composeRule.onNodeWithText("打开文件").assertDoesNotExist()
        composeRule.onNodeWithText("继续恢复").performScrollTo().assertIsEnabled().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("请先完成恢复").assertIsNotEnabled()

        render(
            ApateUiState(
                action = ScreenAction.DISGUISE,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.None,
                operation = OperationUiState.Success(
                    outputUri = Uri.parse("content://test/prepared"),
                    outputDisplayName = null,
                    contentCommitted = false,
                    renamePending = false,
                ),
            ),
        )
        composeRule.onNodeWithText("恢复操作完成").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("上次的操作已撤销，没有写入新文件").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("文件已保存，请到保存位置查看").assertDoesNotExist()
        composeRule.onNodeWithText("已伪装").assertDoesNotExist()
    }

    @Test
    fun deferredRevealWarnsBeforeAndInsideConfirmationAndCancelDoesNotStart() {
        var started = false
        var dismissed = false
        val localState = mutableStateOf(
            ApateUiState(
                action = ScreenAction.REVEAL,
                source = selected(),
                access = AccessCapability.SAVE_AS_ONLY("临时读取授权"),
                outputMode = com.apate.android.operation.OutputMode.SAVE_AS,
                revealPreflight = RevealPreflight.Deferred,
                confirmationRequired = true,
                showConfirmation = true,
                recoveryState = RecoveryState.None,
            ),
        )
        composeRule.setContent {
            com.apate.android.ui.theme.ApateTheme {
                ApateScreen(
                    state = localState.value,
                    onActionChanged = {},
                    onChooseSource = {},
                    onChooseCustomMask = {},
                    onMaskChoiceChanged = {},
                    onOutputModeChanged = {},
                    onStart = { started = true },
                    onConfirm = { started = true },
                    onDismissConfirmation = {
                        dismissed = true
                        localState.value = localState.value.copy(showConfirmation = false)
                    },
                    onRecover = {},
                    onChooseRecoverySource = {},
                    onOpenFile = {},
                )
            }
        }
        val warning = "另存时才能检查文件。普通文件也可能被误认，请先确认来源"
        composeRule.onAllNodesWithText(warning, substring = true).assertCountEquals(2)
        composeRule.onNodeWithText("取消").performClick()
        org.junit.Assert.assertTrue(dismissed)
        org.junit.Assert.assertFalse(started)
        composeRule.onNodeWithText(warning).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun saveAsOnlyAndReadOnlyWithInPlacePreferenceNeverClaimInPlaceOverwrite() {
        listOf(
            AccessCapability.SAVE_AS_ONLY("仅支持另存"),
            AccessCapability.READ_ONLY("Provider 只读"),
        ).forEach { cap ->
            render(
                ApateUiState(
                    action = ScreenAction.DISGUISE,
                    source = selected(),
                    access = cap,
                    outputMode = com.apate.android.operation.OutputMode.IN_PLACE,
                    recoveryState = RecoveryState.None,
                ),
            )
            composeRule.onNodeWithText("请选「另存为」，原件会保留")
                .performScrollTo().assertIsDisplayed()
            composeRule.onAllNodesWithText("将改写原件", substring = true).assertCountEquals(0)
            composeRule.onNodeWithContentDescription("开始伪装").assertIsNotEnabled()
        }
    }

    @Test
    fun coldStartRevealTruncatingRecoveryShowsNeutralCompletionNotDisguiseSuccess() {
        val original = byteArrayOf(0x11, 0x23, 0x47)
        val disguised = byteArrayOf(
            0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
            0x47, 0x23, 0x11, 4, 0, 0, 0,
        )
        val codec = LegacyApateCodec()
        val inspection = codec.inspect(RecoveryMemoryHandle(disguised.copyOf()))
        val journal = InMemoryJournal(
            OperationJournal(
                operationId = "r06-truncating",
                kind = OperationKind.REVEAL,
                phase = JournalPhase.TRUNCATING,
                uri = "content://test/r06-lost",
                originalLength = inspection.originalLength,
                disguisedLength = inspection.disguisedLength,
                maskLength = inspection.maskLength,
                savedHeadLength = inspection.savedHeadLength,
                tailStart = inspection.tailStart,
                originalDisplayName = "source.bin.jpg",
                targetDisplayName = null,
                maskKind = "JPG",
                customMaskUri = null,
                maskSha256 = codec.sha256Range(RecoveryMemoryHandle(disguised.copyOf()), 0, inspection.maskLength.toLong()),
                savedHeadSha256 = codec.sha256RestoredHead(RecoveryMemoryHandle(disguised.copyOf()), inspection),
                updatedAtEpochMillis = 1,
            ),
        )
        val handle = RecoveryMemoryHandle(original.copyOf())
        val gateway = RecoveryFakeGateway(handle)
        val vm = createRecoveryViewModel(gateway, journal)

        waitUntil { vm.state.value.recoveryState is RecoveryState.Pending }
        assertEquals(ScreenAction.DISGUISE, vm.state.value.action)

        vm.onRecoverySourcePicked(Uri.parse("content://test/r06-rebound"))
        waitUntil { vm.state.value.operation is OperationUiState.Success }
        val afterRebind = vm.state.value
        assertTrue(afterRebind.recoveryState is RecoveryState.Pending)
        val rebindOp = afterRebind.operation as OperationUiState.Success
        assertTrue(rebindOp.isRecovery)
        assertFalse(rebindOp.contentCommitted)

        render(afterRebind)
        composeRule.onNodeWithContentDescription("请先完成恢复").assertIsNotEnabled()
        composeRule.onNodeWithText("已找到原件，请继续恢复，还没写入新文件").performScrollTo().assertIsDisplayed()
        composeRule.onAllNodesWithText("已伪装", substring = true).assertCountEquals(0)
        composeRule.onAllNodesWithText("文件已保存，请到保存位置查看").assertCountEquals(0)

        vm.recover(RecoveryAction.RETRY)
        waitUntil {
            val s = vm.state.value
            s.recoveryState is RecoveryState.None &&
                (s.operation as? OperationUiState.Success)?.contentCommitted == true
        }
        val finalState = vm.state.value
        val finalOp = finalState.operation as OperationUiState.Success
        assertTrue(finalOp.isRecovery)
        assertTrue(finalOp.contentCommitted)
        assertArrayEquals(original, handle.snapshot())

        render(finalState)
        composeRule.onNodeWithTag("apate_primary_action").performScrollTo()
            .assertIsNotEnabled()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.ContentDescription, listOf("文件恢复处理完成")))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "恢复已完成"))
        composeRule.onNodeWithTag("apate_operation_result").performScrollTo()
            .assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.ContentDescription, listOf("文件恢复处理完成")))
        composeRule.onAllNodesWithText("文件恢复处理完成").assertCountEquals(2)
        composeRule.onAllNodesWithText("已伪装", substring = true).assertCountEquals(0)
        composeRule.onAllNodesWithText("已还原", substring = true).assertCountEquals(0)
    }

    @Test
    fun headerWritingRecoveryRollbackNeverClaimsDisguiseSuccess() {
        val original = byteArrayOf(0x11, 0x23, 0x47)
        val disguised = byteArrayOf(
            0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
            0x47, 0x23, 0x11, 4, 0, 0, 0,
        )
        val codec = LegacyApateCodec()
        val inspection = codec.inspect(RecoveryMemoryHandle(disguised.copyOf()))
        val journal = InMemoryJournal(
            OperationJournal(
                operationId = "r06-header-writing",
                kind = OperationKind.DISGUISE,
                phase = JournalPhase.HEADER_WRITING,
                uri = "content://test/r06-header",
                originalLength = inspection.originalLength,
                disguisedLength = inspection.disguisedLength,
                maskLength = inspection.maskLength,
                savedHeadLength = inspection.savedHeadLength,
                tailStart = inspection.tailStart,
                originalDisplayName = "source.bin",
                targetDisplayName = "source.bin.jpg",
                maskKind = "JPG",
                customMaskUri = null,
                maskSha256 = codec.sha256Range(RecoveryMemoryHandle(disguised.copyOf()), 0, inspection.maskLength.toLong()),
                savedHeadSha256 = codec.sha256RestoredHead(RecoveryMemoryHandle(disguised.copyOf()), inspection),
                updatedAtEpochMillis = 1,
            ),
        )
        val handle = RecoveryMemoryHandle(disguised.copyOf())
        val vm = createRecoveryViewModel(RecoveryFakeGateway(handle), journal)

        waitUntil { vm.state.value.recoveryState is RecoveryState.Pending }
        vm.recover(RecoveryAction.ROLLBACK)
        waitUntil {
            val s = vm.state.value
            s.recoveryState is RecoveryState.None &&
                (s.operation as? OperationUiState.Success)?.contentCommitted == true
        }
        val finalState = vm.state.value
        assertTrue((finalState.operation as OperationUiState.Success).isRecovery)
        assertArrayEquals(original, handle.snapshot())

        render(finalState)
        composeRule.onAllNodesWithText("文件恢复处理完成").assertCountEquals(2)
        composeRule.onAllNodesWithText("已伪装", substring = true).assertCountEquals(0)
        composeRule.onAllNodesWithText("已还原", substring = true).assertCountEquals(0)
    }

    @Test
    fun recoveryUnavailableUncommittedResultUsesConsistentIncompleteSemantics() {
        render(
            ApateUiState(
                action = ScreenAction.DISGUISE,
                source = selected(),
                access = AccessCapability.IN_PLACE_READY,
                recoveryState = RecoveryState.Unavailable(
                    OperationError(OperationErrorCode.JOURNAL_UNAVAILABLE, "安全操作记录无法读取"),
                ),
                operation = OperationUiState.Success(
                    outputUri = Uri.parse("content://test/uncommitted"),
                    outputDisplayName = null,
                    contentCommitted = false,
                    renamePending = false,
                    isRecovery = true,
                ),
            ),
        )
        composeRule.onNodeWithText("请先查看恢复提示").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("恢复状态尚未完成").assertIsDisplayed()
        composeRule.onNodeWithText("还没写入新文件，请先查看上方提示").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithContentDescription("请先完成恢复").assertIsNotEnabled()
        composeRule.onNodeWithText("打开文件").assertDoesNotExist()
        composeRule.onAllNodesWithText("已伪装", substring = true).assertCountEquals(0)
    }

    private fun waitUntil(timeoutMillis: Long = 5_000, predicate: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return
            Thread.sleep(10)
        }
        throw AssertionError("Timed out waiting for ViewModel state")
    }

    private fun createRecoveryViewModel(gateway: DocumentGateway, journal: OperationJournalStore): ApateViewModel {
        val mutex = Mutex()
        val noMask = object : MaskSource {
            override fun open(reference: MaskReference, operationId: String): OpenedMask =
                throw AssertionError("mask not used in R06 recovery")
        }
        val noStaging = object : StagingInputStore {
            override fun materialize(operationId: String, uri: Uri, expectedSize: Long?): StagedFile =
                throw AssertionError("staging not used")
            override fun openReader(stagedFile: StagedFile): RandomAccessReader =
                throw AssertionError("staging not used")
            override fun cleanup(operationId: String): Boolean = true
        }
        val coordinator = OperationCoordinator(gateway, noMask, noStaging, journal, operationMutex = mutex)
        val recovery = RecoveryCoordinator(gateway, noMask, journal, mutex)
        return ApateViewModel(gateway, coordinator, recovery)
    }

    private class InMemoryJournal(var current: OperationJournal?) : OperationJournalStore {
        override fun write(journal: OperationJournal) {
            current = journal
        }
        override fun read(): OperationJournal? = current
        override fun delete() {
            current = null
        }
    }

    private class RecoveryFakeGateway(private val handle: RecoveryMemoryHandle) : DocumentGateway {
        override fun captureDocument(uri: Uri): DocumentInfo = DocumentInfo(uri, null, handle.size, "test")
        override fun query(uri: Uri): DocumentInfo = DocumentInfo(uri, null, handle.size, "test")
        override fun probeInPlace(uri: Uri): AccessCapability = AccessCapability.IN_PLACE_READY
        override fun openReader(uri: Uri): RandomAccessReader = handle
        override fun openReadWrite(uri: Uri): RandomAccessFileHandle = handle
        override fun openOutput(uri: Uri): SequentialOutput = throw AssertionError("not used")
        override fun rename(uri: Uri, displayName: String): Uri = Uri.parse("content://test/$displayName")
        override fun delete(uri: Uri): Boolean = false
    }

    private class RecoveryMemoryHandle(initial: ByteArray) : RandomAccessFileHandle {
        private var bytes = initial.copyOf()
        private var length = initial.size
        fun snapshot(): ByteArray = bytes.copyOf(length)
        override val size: Long get() = length.toLong()
        override fun readFullyAt(offset: Long, target: ByteArray, targetOffset: Int, length: Int) {
            if (offset < 0 || targetOffset < 0 || length < 0 || offset > this.length - length || targetOffset > target.size - length) {
                throw UnexpectedEof(offset, length)
            }
            System.arraycopy(bytes, offset.toInt(), target, targetOffset, length)
        }
        override fun writeFullyAt(offset: Long, source: ByteArray, sourceOffset: Int, length: Int) {
            if (offset < 0 || sourceOffset < 0 || length < 0 || sourceOffset > source.size - length) {
                throw WriteFailure("invalid write")
            }
            val end = (offset + length).toInt()
            if (end > bytes.size) bytes = bytes.copyOf(end)
            System.arraycopy(source, sourceOffset, bytes, offset.toInt(), length)
            if (end > this.length) this.length = end
        }
        override fun truncate(newSize: Long) {
            length = newSize.toInt()
        }
        override fun sync() = Unit
        override fun close() = Unit
    }

    private fun render(state: ApateUiState) {
        val currentState = renderedState
        if (currentState == null) {
            val firstState = mutableStateOf(state)
            renderedState = firstState
            composeRule.setContent {
                com.apate.android.ui.theme.ApateTheme {
                    ApateScreen(
                        state = firstState.value,
                        onActionChanged = {},
                        onChooseSource = {},
                        onChooseCustomMask = {},
                        onMaskChoiceChanged = {},
                        onOutputModeChanged = {},
                        onStart = {},
                        onConfirm = {},
                        onDismissConfirmation = {},
                        onRecover = {},
                        onChooseRecoverySource = {},
                        onOpenFile = {},
                    )
                }
            }
        } else {
            composeRule.runOnIdle { currentState.value = state }
        }
    }

    private fun selected(): SelectedDocument = SelectedDocument(
        DocumentInfo(Uri.parse("content://test/source"), "source.bin", 10, "内容提供方"),
    )
}
