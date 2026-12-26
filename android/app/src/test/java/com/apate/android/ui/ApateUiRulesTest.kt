package com.apate.android.ui

import com.apate.android.core.LegacyConfidence
import com.apate.android.core.LegacyInspection
import com.apate.android.operation.JournalPhase
import com.apate.android.operation.OperationError
import com.apate.android.operation.OperationErrorCode
import com.apate.android.operation.OperationKind
import com.apate.android.operation.OutputMode
import com.apate.android.operation.RecoveryAction
import com.apate.android.operation.RecoverySummary
import com.apate.android.storage.AccessCapability
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApateUiRulesTest {
    @Test
    fun `unavailable recovery state disables normal calls to action`() {
        assertFalse(
            ApateUiRules.normalOperationsAllowed(
                RecoveryState.Unavailable(OperationError(OperationErrorCode.JOURNAL_UNAVAILABLE, "cannot read")),
            ),
        )
    }

    @Test
    fun `pending recovery state disables normal calls to action`() {
        assertFalse(
            ApateUiRules.normalOperationsAllowed(
                RecoveryState.Pending(
                    RecoverySummary(
                        operationIdPrefix = "12345678",
                        kind = OperationKind.REVEAL,
                        phase = JournalPhase.TRUNCATING,
                        canContinue = false,
                        defaultAction = RecoveryAction.RETRY,
                    ),
                ),
            ),
        )
    }

    @Test
    fun `deferred reveal enables only confirmed save as`() {
        assertTrue(
            ApateUiRules.canStartReveal(
                AccessCapability.SAVE_AS_ONLY("provider requires staging"),
                OutputMode.SAVE_AS,
                RevealPreflight.Deferred,
            ),
        )
        assertTrue(ApateUiRules.requiresRevealConfirmation(OutputMode.SAVE_AS, RevealPreflight.Deferred))
    }

    @Test
    fun `deferred reveal cannot execute in place`() {
        assertFalse(
            ApateUiRules.canExecuteInPlace(
                ScreenAction.REVEAL,
                AccessCapability.IN_PLACE_READY,
                RevealPreflight.Deferred,
            ),
        )
        assertFalse(
            ApateUiRules.canStartReveal(
                AccessCapability.IN_PLACE_READY,
                OutputMode.IN_PLACE,
                RevealPreflight.Deferred,
            ),
        )
    }

    @Test
    fun `invalid reveal disables the call to action`() {
        assertFalse(
            ApateUiRules.canStartReveal(
                AccessCapability.IN_PLACE_READY,
                OutputMode.SAVE_AS,
                RevealPreflight.Invalid,
            ),
        )
    }

    @Test
    fun `structure only reveal always requires confirmation`() {
        val inspection = LegacyInspection(
            disguisedLength = 12,
            maskLength = 4,
            originalLength = 4,
            savedHeadLength = 4,
            tailStart = 4,
            confidence = LegacyConfidence.STRUCTURE_ONLY,
            recognizedMask = null,
        )
        assertTrue(ApateUiRules.requiresRevealConfirmation(OutputMode.SAVE_AS, RevealPreflight.Valid(inspection)))
        assertTrue(ApateUiRules.requiresRevealConfirmation(OutputMode.IN_PLACE, RevealPreflight.Valid(inspection)))
    }

    @Test
    fun `suggested output name matches save as and in place naming rules`() {
        assertEquals(
            "secret.bin.mp4",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.ONE_KEY, null, OutputMode.SAVE_AS),
        )
        assertEquals(
            "secret.bin.jpg",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.JPG, null, OutputMode.IN_PLACE),
        )
        assertEquals(
            "secret.bin.mov",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.MOV, null, OutputMode.SAVE_AS),
        )
        assertEquals(
            "secret.bin.exe",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.EXE, null, OutputMode.SAVE_AS),
        )
        assertEquals(
            "secret.bin.gif",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.CUSTOM, "mask.gif", OutputMode.SAVE_AS),
        )
        assertEquals(
            "secret.bin.disguised",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.CUSTOM, "mask", OutputMode.SAVE_AS),
        )
        assertEquals(
            "secret.bin",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, "secret.bin", MaskChoice.CUSTOM, "mask", OutputMode.IN_PLACE),
        )
        assertEquals(
            "Velune.jpg",
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, null, MaskChoice.JPG, null, OutputMode.SAVE_AS),
        )
        assertNull(
            ApateUiRules.suggestedOutputName(ScreenAction.DISGUISE, null, MaskChoice.JPG, null, OutputMode.IN_PLACE),
        )
        assertEquals(
            "secret.bin",
            ApateUiRules.suggestedOutputName(ScreenAction.REVEAL, "secret.bin.mp4", MaskChoice.ONE_KEY, null, OutputMode.SAVE_AS),
        )
        assertEquals(
            "archive.restored",
            ApateUiRules.suggestedOutputName(ScreenAction.REVEAL, "archive", MaskChoice.ONE_KEY, null, OutputMode.SAVE_AS),
        )
        assertEquals(
            "Velune.restored",
            ApateUiRules.suggestedOutputName(ScreenAction.REVEAL, null, MaskChoice.ONE_KEY, null, OutputMode.SAVE_AS),
        )
        assertNull(
            ApateUiRules.suggestedOutputName(ScreenAction.REVEAL, null, MaskChoice.ONE_KEY, null, OutputMode.IN_PLACE),
        )
    }

    @Test
    fun `disguise name exposure helper detects original filename in default output`() {
        assertTrue(ApateUiRules.disguiseNameMayExposeOriginal(ScreenAction.DISGUISE, "secret.pdf", "secret.pdf.mp4"))
        assertTrue(ApateUiRules.disguiseNameMayExposeOriginal(ScreenAction.DISGUISE, "Secret.pdf", "secret.pdf.jpg"))
        assertFalse(ApateUiRules.disguiseNameMayExposeOriginal(ScreenAction.DISGUISE, "secret.pdf", "renamed.mp4"))
        assertFalse(ApateUiRules.disguiseNameMayExposeOriginal(ScreenAction.REVEAL, "secret.pdf.mp4", "secret.pdf"))
        assertFalse(ApateUiRules.disguiseNameMayExposeOriginal(ScreenAction.DISGUISE, null, "Velune.mp4"))
    }

    @Test
    fun `output name notice avoids claiming in place overwrite when source cannot run in place`() {
        assertEquals(
            "请选「另存为」，原件会保留",
            ApateUiRules.outputNameNoticeText(
                hasSource = true,
                sourceDisplayName = "source.bin",
                access = AccessCapability.SAVE_AS_ONLY("non-seekable"),
                outputMode = OutputMode.IN_PLACE,
                suggestedName = "source.bin.mp4",
            ),
        )
        assertEquals(
            "请选「另存为」，原件会保留",
            ApateUiRules.outputNameNoticeText(
                hasSource = true,
                sourceDisplayName = "source.bin",
                access = AccessCapability.READ_ONLY("read-only"),
                outputMode = OutputMode.IN_PLACE,
                suggestedName = "source.bin.mp4",
            ),
        )
        assertEquals(
            "建议保存为 source.bin.mp4，另存时请避开原件",
            ApateUiRules.outputNameNoticeText(
                hasSource = true,
                sourceDisplayName = "source.bin",
                access = AccessCapability.SAVE_AS_ONLY("non-seekable"),
                outputMode = OutputMode.SAVE_AS,
                suggestedName = "source.bin.mp4",
            ),
        )
        assertEquals(
            "将改写原件，并尝试改名为 source.bin.mp4",
            ApateUiRules.outputNameNoticeText(
                hasSource = true,
                sourceDisplayName = "source.bin",
                access = AccessCapability.IN_PLACE_READY,
                outputMode = OutputMode.IN_PLACE,
                suggestedName = "source.bin.mp4",
            ),
        )
        assertNull(
            ApateUiRules.outputNameNoticeText(
                hasSource = false,
                sourceDisplayName = null,
                access = AccessCapability.UNKNOWN,
                outputMode = OutputMode.IN_PLACE,
                suggestedName = null,
            ),
        )
    }

    @Test
    fun `success display name fallback distinguishes committed outputs from recovery operations`() {
        val pending = RecoveryState.Pending(
            RecoverySummary(
                operationIdPrefix = "12345678",
                kind = OperationKind.REVEAL,
                phase = JournalPhase.TRUNCATING,
                canContinue = false,
                defaultAction = RecoveryAction.RETRY,
            ),
        )
        assertEquals(
            "文件已保存，请到保存位置查看",
            ApateUiRules.successDisplayNameText(null, contentCommitted = true, recoveryState = RecoveryState.None),
        )
        assertEquals(
            "actual (1).mp4",
            ApateUiRules.successDisplayNameText("actual (1).mp4", contentCommitted = true, recoveryState = RecoveryState.None),
        )
        assertEquals(
            "已找到原件，请继续恢复，还没写入新文件",
            ApateUiRules.successDisplayNameText(null, contentCommitted = false, recoveryState = pending),
        )
        assertEquals(
            "上次的操作已撤销，没有写入新文件",
            ApateUiRules.successDisplayNameText("   ", contentCommitted = false, recoveryState = RecoveryState.None),
        )
    }
}
