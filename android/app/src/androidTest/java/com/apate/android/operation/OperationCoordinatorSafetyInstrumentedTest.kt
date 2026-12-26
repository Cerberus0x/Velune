package com.apate.android.operation

import android.net.Uri
import android.system.OsConstants
import com.apate.android.core.BuiltInMask
import com.apate.android.core.LegacyConstants
import com.apate.android.core.RandomAccessFileHandle
import com.apate.android.core.RandomAccessReader
import com.apate.android.core.SequentialOutput
import com.apate.android.core.UnexpectedEof
import com.apate.android.core.WriteFailure
import com.apate.android.storage.AccessCapability
import com.apate.android.storage.DocumentGateway
import com.apate.android.storage.DocumentInfo
import com.apate.android.storage.MaskDescriptor
import com.apate.android.storage.MaskReference
import com.apate.android.storage.MaskSource
import com.apate.android.storage.OpenedMask
import com.apate.android.storage.PosixOperationException
import com.apate.android.storage.StagedFile
import com.apate.android.storage.StagingInputStore
import com.apate.android.storage.StorageFailure
import com.apate.android.storage.StorageFailureKind
import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Compiled this round; executed later only on the explicitly approved emulator. */
class OperationCoordinatorSafetyInstrumentedTest {
    @Test
    fun existingJournalBlocksNewInPlaceBeforeGatewayMaskStagingOrOutput() = runBlocking {
        val dependencies = CountingDependencies()
        val result = coordinator(FakeJournal(record()), dependencies).execute(request(OutputMode.IN_PLACE))

        assertFailure(result, OperationErrorCode.RECOVERY_PENDING)
        dependencies.assertNotCalled()
    }

    @Test
    fun existingJournalBlocksNewSaveAsBeforeGatewayMaskStagingOrOutput() = runBlocking {
        val dependencies = CountingDependencies()
        val result = coordinator(FakeJournal(record()), dependencies).execute(request(OutputMode.SAVE_AS))

        assertFailure(result, OperationErrorCode.RECOVERY_PENDING)
        dependencies.assertNotCalled()
    }

    @Test
    fun unreadableJournalBlocksAllNewOperationsBeforeDependencies() = runBlocking {
        listOf(OutputMode.IN_PLACE, OutputMode.SAVE_AS).forEach { mode ->
            val dependencies = CountingDependencies()
            val result = coordinator(FakeJournal(unavailable = true), dependencies).execute(request(mode))

            assertFailure(result, OperationErrorCode.JOURNAL_UNAVAILABLE)
            dependencies.assertNotCalled()
        }
    }

    @Test
    fun saveAsRevealInvalidInspectionDeletesCreatedOutputWhenDeleteSucceeds() = runBlocking {
        val dependencies = CountingDependencies(deleteResult = true)
        val output = Uri.parse("content://test/output")
        val result = coordinator(FakeJournal(), dependencies).execute(request(OutputMode.SAVE_AS, output))

        assertFailure(result, OperationErrorCode.INVALID_LEGACY_FORMAT)
        result as OperationResult.Failure
        assertNull(result.outputUri)
        assertEquals(1, dependencies.deleteCalls)
        assertEquals(0, dependencies.outputCalls)
    }

    @Test
    fun saveAsRevealInvalidInspectionRetainsOutputUriWhenDeleteFails() = runBlocking {
        val dependencies = CountingDependencies(deleteResult = false)
        val output = Uri.parse("content://test/output")
        val result = coordinator(FakeJournal(), dependencies).execute(request(OutputMode.SAVE_AS, output))

        assertFailure(result, OperationErrorCode.INVALID_LEGACY_FORMAT)
        result as OperationResult.Failure
        assertEquals(output, result.outputUri)
        assertEquals(1, dependencies.deleteCalls)
    }

    @Test
    fun nonSeekableSaveAsRevealStagesBeforeItsDeferredInspection() = runBlocking {
        val dependencies = CountingDependencies(nonSeekableInput = true, deleteResult = true)
        val result = coordinator(FakeJournal(), dependencies).execute(request(OutputMode.SAVE_AS))

        assertFailure(result, OperationErrorCode.INVALID_LEGACY_FORMAT)
        assertEquals(1, dependencies.stagingMaterializeCalls)
        assertEquals(1, dependencies.stagingOpenCalls)
        assertEquals(1, dependencies.stagingCleanupCalls)
    }

    @Test
    fun inPlaceRenameFailureKeepsCommittedContentAndRecordsRenamePending() = runBlocking {
        val dependencies = RenameFailureDependencies()
        val journal = TrackingJournal()
        val source = DocumentInfo(Uri.parse("content://test/source"), "three.bin", 3, "test")

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = source,
                outputMode = OutputMode.IN_PLACE,
                mask = MaskReference.BuiltIn(BuiltInMask.JPG),
            ),
        )

        assertTrue(result is OperationResult.Success)
        result as OperationResult.Success
        assertTrue(result.contentCommitted)
        assertTrue(result.renamePending)
        assertEquals(source.uri, result.outputUri)
        assertEquals(source.displayName, result.outputDisplayName)
        assertEquals(1, dependencies.renameCalls)
        assertEquals(JournalPhase.RENAME_PENDING, journal.current?.phase)
        assertEquals(0, journal.deleteCalls)
        assertArrayEquals(
            byteArrayOf(
                0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
                0x47, 0x23, 0x11, 4, 0, 0, 0,
            ),
            dependencies.handle.snapshot(),
        )
    }

    @Test
    fun saveAsDisguiseSameSourceRejectedWithoutOpeningOutputOrDeleting() = runBlocking {
        val sourceUri = Uri.parse("content://test/same-source-disguise")
        val originalBytes = byteArrayOf(0x11, 0x23, 0x47)
        val originalHash = sha256(originalBytes)
        val dependencies = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = originalBytes,
            outputQueryResult = DocumentInfo(sourceUri, "three.bin", originalBytes.size.toLong(), "test"),
        )
        val journal = TrackingJournal()

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "three.bin", originalBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.BuiltIn(BuiltInMask.JPG),
                outputUri = sourceUri,
            ),
        )

        assertTrue("Expected failure but got $result", result is OperationResult.Failure)
        result as OperationResult.Failure
        assertEquals(OperationErrorCode.SAVE_AS_REQUIRED, result.error.code)
        assertFalse(result.recoveryAvailable)
        assertNull(result.outputUri)
        assertEquals(0, dependencies.openReaderCalls)
        assertEquals(0, dependencies.openOutputCalls)
        assertEquals(0, dependencies.openReadWriteCalls)
        assertEquals(0, dependencies.deleteCalls)
        assertEquals(0, dependencies.renameCalls)
        assertEquals(0, dependencies.maskOpenCalls)
        assertEquals(0, dependencies.stagingMaterializeCalls)
        assertEquals(0, journal.writeCalls)
        assertEquals(0, journal.deleteCalls)
        assertEquals(originalBytes.size, dependencies.bytesOf(sourceUri).size)
        assertEquals(originalHash, sha256(dependencies.bytesOf(sourceUri)))
    }

    @Test
    fun saveAsRevealValidSameSourceRejectedPreservingSourceLengthAndSha256() = runBlocking {
        val sourceUri = Uri.parse("content://test/same-source-reveal-valid")
        val disguisedBytes = byteArrayOf(
            0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
            0x47, 0x23, 0x11, 4, 0, 0, 0,
        )
        val originalHash = sha256(disguisedBytes)
        val dependencies = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = disguisedBytes,
            outputQueryResult = DocumentInfo(sourceUri, "three.bin.jpg", disguisedBytes.size.toLong(), "test"),
        )
        val journal = TrackingJournal()

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.REVEAL,
                source = DocumentInfo(sourceUri, "three.bin.jpg", disguisedBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                outputUri = sourceUri,
            ),
        )

        assertTrue("Expected failure but got $result", result is OperationResult.Failure)
        result as OperationResult.Failure
        assertEquals(OperationErrorCode.SAVE_AS_REQUIRED, result.error.code)
        assertFalse(result.recoveryAvailable)
        assertNull(result.outputUri)
        assertEquals(0, dependencies.openReaderCalls)
        assertEquals(0, dependencies.openOutputCalls)
        assertEquals(0, dependencies.deleteCalls)
        assertEquals(0, dependencies.renameCalls)
        assertEquals(0, journal.writeCalls)
        assertEquals(disguisedBytes.size, dependencies.bytesOf(sourceUri).size)
        assertEquals(originalHash, sha256(dependencies.bytesOf(sourceUri)))
    }

    @Test
    fun saveAsRevealInvalidSameSourceRejectedBeforeDeleteBranch() = runBlocking {
        listOf(true, false).forEach { deleteResult ->
            val sourceUri = Uri.parse("content://test/same-source-reveal-invalid-$deleteResult")
            val invalidBytes = byteArrayOf(1, 2, 3, 4, 5)
            val originalHash = sha256(invalidBytes)
            val dependencies = SaveAsDependencies(
                sourceUri = sourceUri,
                initialSourceBytes = invalidBytes,
                deleteResult = deleteResult,
            )
            val journal = TrackingJournal()

            val result = coordinator(journal, dependencies).execute(
                OperationRequest(
                    kind = OperationKind.REVEAL,
                    source = DocumentInfo(sourceUri, "plain.bin", invalidBytes.size.toLong(), "test"),
                    outputMode = OutputMode.SAVE_AS,
                    outputUri = sourceUri,
                ),
            )

            assertTrue("Expected failure but got $result", result is OperationResult.Failure)
            result as OperationResult.Failure
            assertEquals("deleteResult=$deleteResult", OperationErrorCode.SAVE_AS_REQUIRED, result.error.code)
            assertFalse("deleteResult=$deleteResult", result.recoveryAvailable)
            assertNull("deleteResult=$deleteResult must not return source URI", result.outputUri)
            assertEquals("deleteResult=$deleteResult", 0, dependencies.openReaderCalls)
            assertEquals("deleteResult=$deleteResult", 0, dependencies.openOutputCalls)
            assertEquals("deleteResult=$deleteResult", 0, dependencies.deleteCalls)
            assertEquals("deleteResult=$deleteResult", 0, journal.writeCalls)
            assertEquals(invalidBytes.size, dependencies.bytesOf(sourceUri).size)
            assertEquals(originalHash, sha256(dependencies.bytesOf(sourceUri)))
        }
    }

    @Test
    fun existingJournalBlocksSameSourceSaveAsBeforeSameSourceCheck() = runBlocking {
        val sourceUri = Uri.parse("content://test/source")
        val dependencies = CountingDependencies()
        val result = coordinator(FakeJournal(record()), dependencies).execute(
            OperationRequest(
                kind = OperationKind.REVEAL,
                source = DocumentInfo(sourceUri, "source.apate", 0, "test"),
                outputMode = OutputMode.SAVE_AS,
                outputUri = sourceUri,
            ),
        )

        assertFailure(result, OperationErrorCode.RECOVERY_PENDING)
        dependencies.assertNotCalled()
    }

    @Test
    fun saveAsDifferentUriDisguiseAndRevealMatchExpectedBytes() = runBlocking {
        val sourceUri = Uri.parse("content://test/source-diff")
        val disguisedUri = Uri.parse("content://test/out-disguised")
        val revealedUri = Uri.parse("content://test/out-revealed")
        val originalBytes = byteArrayOf(0x11, 0x23, 0x47)
        val expectedDisguised = byteArrayOf(
            0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
            0x47, 0x23, 0x11, 4, 0, 0, 0,
        )

        val disguiseDeps = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = originalBytes,
            outputQueryResult = DocumentInfo(disguisedUri, "renamed.jpg", expectedDisguised.size.toLong(), "test"),
        )
        val disguiseResult = coordinator(TrackingJournal(), disguiseDeps).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "three.bin", originalBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.BuiltIn(BuiltInMask.JPG),
                outputUri = disguisedUri,
            ),
        )
        assertTrue(disguiseResult is OperationResult.Success)
        disguiseResult as OperationResult.Success
        assertEquals(disguisedUri, disguiseResult.outputUri)
        assertEquals("renamed.jpg", disguiseResult.outputDisplayName)
        assertTrue(disguiseResult.contentCommitted)
        assertFalse(disguiseResult.renamePending)
        assertEquals(1, disguiseDeps.queryCalls)
        assertEquals(0, disguiseDeps.captureCalls)
        assertEquals(0, disguiseDeps.deleteCalls)
        assertArrayEquals(originalBytes, disguiseDeps.bytesOf(sourceUri))
        assertArrayEquals(expectedDisguised, disguiseDeps.bytesOf(disguisedUri))

        val revealDeps = SaveAsDependencies(
            sourceUri = disguisedUri,
            initialSourceBytes = expectedDisguised,
            outputQueryResult = DocumentInfo(revealedUri, "three (1).bin", originalBytes.size.toLong(), "test"),
        )
        val revealResult = coordinator(TrackingJournal(), revealDeps).execute(
            OperationRequest(
                kind = OperationKind.REVEAL,
                source = DocumentInfo(disguisedUri, "three.bin.jpg", expectedDisguised.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                outputUri = revealedUri,
            ),
        )
        assertTrue(revealResult is OperationResult.Success)
        revealResult as OperationResult.Success
        assertEquals(revealedUri, revealResult.outputUri)
        assertEquals("three (1).bin", revealResult.outputDisplayName)
        assertTrue(revealResult.contentCommitted)
        assertFalse(revealResult.renamePending)
        assertEquals(1, revealDeps.queryCalls)
        assertEquals(0, revealDeps.captureCalls)
        assertEquals(0, revealDeps.deleteCalls)
        assertArrayEquals(expectedDisguised, revealDeps.bytesOf(disguisedUri))
        assertArrayEquals(originalBytes, revealDeps.bytesOf(revealedUri))
    }

    @Test
    fun saveAsUnlocatableSourceFailsWithoutOpeningOutputOrDeleting() = runBlocking {
        val sourceUri = Uri.parse("content://test/missing-source")
        val outputUri = Uri.parse("content://test/unused-output")
        val dependencies = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = byteArrayOf(),
            sourceOpenFailure = StorageFailure(StorageFailureKind.DOCUMENT_NOT_FOUND, "missing"),
        )
        val journal = TrackingJournal()

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "missing.bin", 3, "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.BuiltIn(BuiltInMask.JPG),
                outputUri = outputUri,
            ),
        )

        assertTrue(result is OperationResult.Failure)
        result as OperationResult.Failure
        assertNull(result.outputUri)
        assertEquals(0, dependencies.openOutputCalls)
        assertEquals(0, dependencies.deleteCalls)
        assertEquals(0, journal.writeCalls)
    }

    @Test
    fun saveAsOutputDisplayNameQueryNullBlankOrFailurePreservesWrittenFile() = runBlocking {
        val originalBytes = byteArrayOf(0x11, 0x23, 0x47)
        val expectedDisguised = byteArrayOf(
            0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xe1.toByte(),
            0x47, 0x23, 0x11, 4, 0, 0, 0,
        )
        val cases = listOf<Pair<String, (Uri) -> DocumentInfo>>(
            "null" to { uri -> DocumentInfo(uri, null, null, "test") },
            "blank" to { uri -> DocumentInfo(uri, "   ", null, "test") },
            "restricted" to { throw StorageFailure(StorageFailureKind.PERMISSION_DENIED, "restricted") },
            "exception" to { throw IllegalStateException("provider failure") },
        )

        listOf(OperationKind.DISGUISE, OperationKind.REVEAL).forEach { kind ->
            cases.forEach { (label, queryBehavior) ->
                val sourceUri = Uri.parse("content://test/src-$kind-$label")
                val outputUri = Uri.parse("content://test/out-$kind-$label")
                val inputBytes = if (kind == OperationKind.DISGUISE) originalBytes else expectedDisguised
                val expectedBytes = if (kind == OperationKind.DISGUISE) expectedDisguised else originalBytes
                val deps = SaveAsDependencies(
                    sourceUri = sourceUri,
                    initialSourceBytes = inputBytes,
                    outputQuery = queryBehavior,
                )

                val result = coordinator(TrackingJournal(), deps).execute(
                    OperationRequest(
                        kind = kind,
                        source = DocumentInfo(sourceUri, "source-name.bin", inputBytes.size.toLong(), "test"),
                        outputMode = OutputMode.SAVE_AS,
                        mask = if (kind == OperationKind.DISGUISE) MaskReference.BuiltIn(BuiltInMask.JPG) else null,
                        outputUri = outputUri,
                    ),
                )

                assertTrue("$kind/$label expected Success but got $result", result is OperationResult.Success)
                result as OperationResult.Success
                assertEquals("$kind/$label", outputUri, result.outputUri)
                assertNull("$kind/$label must not fall back to source name", result.outputDisplayName)
                assertEquals("$kind/$label must query output once", 1, deps.queryCalls)
                assertEquals("$kind/$label must not use captureDocument", 0, deps.captureCalls)
                assertEquals("$kind/$label must not delete committed output", 0, deps.deleteCalls)
                assertArrayEquals("$kind/$label", expectedBytes, deps.bytesOf(outputUri))
            }
        }
    }

    @Test
    fun inPlaceRenameSuccessReturnsRenamedUriAndDesiredName() = runBlocking {
        val dependencies = RenameFailureDependencies(failRename = false)
        val journal = TrackingJournal()
        val source = DocumentInfo(Uri.parse("content://test/source"), "three.bin", 3, "test")

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = source,
                outputMode = OutputMode.IN_PLACE,
                mask = MaskReference.BuiltIn(BuiltInMask.JPG),
            ),
        )

        assertTrue(result is OperationResult.Success)
        result as OperationResult.Success
        assertEquals(Uri.parse("content://test/three.bin.jpg"), result.outputUri)
        assertEquals("three.bin.jpg", result.outputDisplayName)
        assertTrue(result.contentCommitted)
        assertFalse(result.renamePending)
        assertEquals(1, dependencies.renameCalls)
        assertNull(journal.current)
        assertEquals(1, journal.deleteCalls)
    }

    @Test
    fun saveAsDisguiseCustomMaskSameUriRejectedWithoutMutatingSourceOrMask() = runBlocking {
        val sourceUri = Uri.parse("content://test/r03-source")
        val maskUri = Uri.parse("content://test/r03-custom-mask")
        val sourceBytes = byteArrayOf(0x11, 0x23, 0x47)
        val maskBytes = byteArrayOf(0x31, 0x32, 0x33, 0x34)
        val sourceHash = sha256(sourceBytes)
        val maskHash = sha256(maskBytes)
        val dependencies = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = sourceBytes,
            extraFiles = mapOf(maskUri.toString() to maskBytes),
        )
        val journal = TrackingJournal()

        val result = coordinator(journal, dependencies).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "source.bin", sourceBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.Custom(DocumentInfo(maskUri, "mask.bin", maskBytes.size.toLong(), "test")),
                outputUri = maskUri,
            ),
        )

        assertTrue("Expected failure but got $result", result is OperationResult.Failure)
        result as OperationResult.Failure
        assertEquals(OperationErrorCode.SAVE_AS_REQUIRED, result.error.code)
        assertFalse(result.recoveryAvailable)
        assertNull(result.outputUri)
        assertEquals(0, dependencies.openReaderCalls)
        assertEquals(0, dependencies.openOutputCalls)
        assertEquals(0, dependencies.openReadWriteCalls)
        assertEquals(0, dependencies.maskOpenCalls)
        assertEquals(0, dependencies.stagingMaterializeCalls)
        assertEquals(0, dependencies.deleteCalls)
        assertEquals(0, dependencies.renameCalls)
        assertEquals(0, journal.writeCalls)
        assertEquals(0, journal.deleteCalls)
        assertEquals(sourceBytes.size, dependencies.bytesOf(sourceUri).size)
        assertEquals(sourceHash, sha256(dependencies.bytesOf(sourceUri)))
        assertEquals(maskBytes.size, dependencies.bytesOf(maskUri).size)
        assertEquals(maskHash, sha256(dependencies.bytesOf(maskUri)))
    }

    @Test
    fun saveAsDisguiseCustomMaskSameUriWithMaskFailureRejectedBeforeMaskOpenOrDelete() = runBlocking {
        val sourceUri = Uri.parse("content://test/r03-fail-source")
        val maskUri = Uri.parse("content://test/r03-fail-mask")
        val sourceBytes = byteArrayOf(0x11, 0x23, 0x47)
        val maskBytes = byteArrayOf(0x31, 0x32, 0x33, 0x34)
        val maskHash = sha256(maskBytes)
        listOf(
            StorageFailure(StorageFailureKind.INSUFFICIENT_SPACE, "mask staging full"),
            StorageFailure(StorageFailureKind.PERMISSION_DENIED, "mask denied"),
            StorageFailure(StorageFailureKind.IO, "mask io"),
        ).forEach { injectedFailure ->
            val dependencies = SaveAsDependencies(
                sourceUri = sourceUri,
                initialSourceBytes = sourceBytes,
                extraFiles = mapOf(maskUri.toString() to maskBytes),
                maskOpenFailure = injectedFailure,
                deleteResult = true,
            )
            val journal = TrackingJournal()

            val result = coordinator(journal, dependencies).execute(
                OperationRequest(
                    kind = OperationKind.DISGUISE,
                    source = DocumentInfo(sourceUri, "source.bin", sourceBytes.size.toLong(), "test"),
                    outputMode = OutputMode.SAVE_AS,
                    mask = MaskReference.Custom(DocumentInfo(maskUri, "mask.bin", maskBytes.size.toLong(), "test")),
                    outputUri = maskUri,
                ),
            )

            assertTrue("${injectedFailure.kind}: expected failure but got $result", result is OperationResult.Failure)
            result as OperationResult.Failure
            assertEquals("${injectedFailure.kind}", OperationErrorCode.SAVE_AS_REQUIRED, result.error.code)
            assertFalse("${injectedFailure.kind}", result.recoveryAvailable)
            assertNull("${injectedFailure.kind} must not return mask URI", result.outputUri)
            assertEquals("${injectedFailure.kind}", 0, dependencies.openReaderCalls)
            assertEquals("${injectedFailure.kind}", 0, dependencies.openOutputCalls)
            assertEquals("${injectedFailure.kind}", 0, dependencies.maskOpenCalls)
            assertEquals("${injectedFailure.kind}", 0, dependencies.stagingMaterializeCalls)
            assertEquals("${injectedFailure.kind}", 0, dependencies.deleteCalls)
            assertEquals("${injectedFailure.kind}", 0, dependencies.renameCalls)
            assertEquals("${injectedFailure.kind}", 0, journal.writeCalls)
            assertEquals("${injectedFailure.kind}", maskBytes.size, dependencies.bytesOf(maskUri).size)
            assertEquals("${injectedFailure.kind}", maskHash, sha256(dependencies.bytesOf(maskUri)))
        }
    }

    @Test
    fun existingAndUnreadableJournalsBlockCustomMaskSameUriSaveAsFirst() = runBlocking {
        val sourceUri = Uri.parse("content://test/r03-journal-source")
        val maskUri = Uri.parse("content://test/r03-journal-mask")
        val request = OperationRequest(
            kind = OperationKind.DISGUISE,
            source = DocumentInfo(sourceUri, "source.bin", 3, "test"),
            outputMode = OutputMode.SAVE_AS,
            mask = MaskReference.Custom(DocumentInfo(maskUri, "mask.bin", 4, "test")),
            outputUri = maskUri,
        )

        val pendingDeps = CountingDependencies()
        assertFailure(coordinator(FakeJournal(record()), pendingDeps).execute(request), OperationErrorCode.RECOVERY_PENDING)
        pendingDeps.assertNotCalled()

        val corruptDeps = CountingDependencies()
        assertFailure(coordinator(FakeJournal(unavailable = true), corruptDeps).execute(request), OperationErrorCode.JOURNAL_UNAVAILABLE)
        corruptDeps.assertNotCalled()

        val schemaOneJournal = object : OperationJournalStore {
            override fun write(journal: OperationJournal) = Unit
            override fun read(): OperationJournal? = try {
                JournalJson.decode("{\"schemaVersion\":1}")
            } catch (error: JournalFormatException) {
                throw JournalUnavailable("unsupported schema", error)
            }
            override fun delete() = Unit
        }
        val schemaOneDeps = CountingDependencies()
        assertFailure(coordinator(schemaOneJournal, schemaOneDeps).execute(request), OperationErrorCode.JOURNAL_UNAVAILABLE)
        schemaOneDeps.assertNotCalled()
    }

    @Test
    fun saveAsDisguiseCustomMaskDifferentUriMatchesExpectedBytesAndPreservesMaskOnFailure() = runBlocking {
        val sourceUri = Uri.parse("content://test/r03-diff-source")
        val maskUri = Uri.parse("content://test/r03-diff-mask")
        val outputUri = Uri.parse("content://test/r03-diff-output")
        val sourceBytes = byteArrayOf(0x11, 0x23, 0x47)
        val maskBytes = byteArrayOf(0x31, 0x32, 0x33, 0x34)
        val expectedOutput = byteArrayOf(0x31, 0x32, 0x33, 0x34, 0x47, 0x23, 0x11, 4, 0, 0, 0)

        val deps = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = sourceBytes,
            extraFiles = mapOf(maskUri.toString() to maskBytes),
            outputQueryResult = DocumentInfo(outputUri, "custom-out.mask", expectedOutput.size.toLong(), "test"),
        )
        val result = coordinator(TrackingJournal(), deps).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "source.bin", sourceBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.Custom(DocumentInfo(maskUri, "custom.mask", maskBytes.size.toLong(), "test")),
                outputUri = outputUri,
            ),
        )
        assertTrue(result is OperationResult.Success)
        result as OperationResult.Success
        assertEquals(outputUri, result.outputUri)
        assertEquals("custom-out.mask", result.outputDisplayName)
        assertEquals(1, deps.queryCalls)
        assertEquals(0, deps.captureCalls)
        assertEquals(0, deps.deleteCalls)
        assertArrayEquals(sourceBytes, deps.bytesOf(sourceUri))
        assertArrayEquals(maskBytes, deps.bytesOf(maskUri))
        assertArrayEquals(expectedOutput, deps.bytesOf(outputUri))

        val failOutputUri = Uri.parse("content://test/r03-diff-output-fail")
        val failDeps = SaveAsDependencies(
            sourceUri = sourceUri,
            initialSourceBytes = sourceBytes,
            extraFiles = mapOf(
                maskUri.toString() to maskBytes,
                failOutputUri.toString() to ByteArray(0),
            ),
            maskOpenFailure = StorageFailure(StorageFailureKind.INSUFFICIENT_SPACE, "mask staging full"),
            deleteResult = true,
        )
        val failResult = coordinator(TrackingJournal(), failDeps).execute(
            OperationRequest(
                kind = OperationKind.DISGUISE,
                source = DocumentInfo(sourceUri, "source.bin", sourceBytes.size.toLong(), "test"),
                outputMode = OutputMode.SAVE_AS,
                mask = MaskReference.Custom(DocumentInfo(maskUri, "custom.mask", maskBytes.size.toLong(), "test")),
                outputUri = failOutputUri,
            ),
        )
        assertFailure(failResult, OperationErrorCode.INSUFFICIENT_SPACE)
        assertEquals(1, failDeps.deleteCalls)
        assertArrayEquals(maskBytes, failDeps.bytesOf(maskUri))
        assertFalse(failDeps.exists(failOutputUri))
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun coordinator(journal: OperationJournalStore, dependencies: CountingDependencies): OperationCoordinator =
        OperationCoordinator(
            gateway = dependencies,
            maskRepository = dependencies,
            stagingStore = dependencies,
            journal = journal,
            operationMutex = Mutex(),
        )

    private fun coordinator(journal: OperationJournalStore, dependencies: RenameFailureDependencies): OperationCoordinator =
        OperationCoordinator(
            gateway = dependencies,
            maskRepository = dependencies,
            stagingStore = dependencies,
            journal = journal,
            operationMutex = Mutex(),
        )

    private fun coordinator(journal: OperationJournalStore, dependencies: SaveAsDependencies): OperationCoordinator =
        OperationCoordinator(
            gateway = dependencies,
            maskRepository = dependencies,
            stagingStore = dependencies,
            journal = journal,
            operationMutex = Mutex(),
        )

    private fun request(mode: OutputMode, outputUri: Uri? = Uri.parse("content://test/output")): OperationRequest =
        OperationRequest(
            kind = OperationKind.REVEAL,
            source = DocumentInfo(Uri.parse("content://test/source"), "source.apate", 0, "test"),
            outputMode = mode,
            mask = MaskReference.BuiltIn(BuiltInMask.JPG),
            outputUri = if (mode == OutputMode.SAVE_AS) outputUri else null,
        )

    private fun assertFailure(result: OperationResult, code: OperationErrorCode) {
        assertTrue(result is OperationResult.Failure)
        result as OperationResult.Failure
        assertEquals(code, result.error.code)
        if (code == OperationErrorCode.RECOVERY_PENDING || code == OperationErrorCode.JOURNAL_UNAVAILABLE) {
            assertTrue(result.recoveryAvailable)
        }
    }

    private fun record(): OperationJournal = OperationJournal(
        operationId = "operation",
        kind = OperationKind.REVEAL,
        phase = JournalPhase.TRUNCATING,
        uri = "content://test/source",
        originalLength = 0,
        disguisedLength = 5,
        maskLength = 1,
        savedHeadLength = 0,
        tailStart = 1,
        originalDisplayName = "source.apate",
        targetDisplayName = "source",
        maskKind = "JPG",
        customMaskUri = null,
        maskSha256 = "a".repeat(64),
        savedHeadSha256 = "b".repeat(64),
        updatedAtEpochMillis = 1,
    )

    private class FakeJournal(
        private val current: OperationJournal? = null,
        private val unavailable: Boolean = false,
    ) : OperationJournalStore {
        override fun write(journal: OperationJournal) = Unit

        override fun read(): OperationJournal? {
            if (unavailable) throw JournalUnavailable("corrupt")
            return current
        }

        override fun delete() = Unit
    }

    private class TrackingJournal : OperationJournalStore {
        var current: OperationJournal? = null
            private set
        var writeCalls = 0
            private set
        var deleteCalls = 0
            private set

        override fun write(journal: OperationJournal) {
            writeCalls++
            current = journal
        }

        override fun read(): OperationJournal? = current

        override fun delete() {
            deleteCalls++
            current = null
        }
    }

    private class CountingDependencies(
        private val nonSeekableInput: Boolean = false,
        private val deleteResult: Boolean = false,
    ) : DocumentGateway, MaskSource, StagingInputStore {
        var gatewayCalls = 0
        var maskCalls = 0
        var stagingMaterializeCalls = 0
        var stagingOpenCalls = 0
        var stagingCleanupCalls = 0
        var outputCalls = 0
        var deleteCalls = 0

        override fun captureDocument(uri: Uri): DocumentInfo = unexpectedGateway()

        override fun query(uri: Uri): DocumentInfo = unexpectedGateway()

        override fun probeInPlace(uri: Uri): AccessCapability = unexpectedGateway()

        override fun openReader(uri: Uri): RandomAccessReader {
            gatewayCalls++
            return if (nonSeekableInput) NonSeekableReader() else InvalidReader()
        }

        override fun openReadWrite(uri: Uri): RandomAccessFileHandle = unexpectedGateway()

        override fun openOutput(uri: Uri): SequentialOutput {
            gatewayCalls++
            outputCalls++
            throw AssertionError("invalid inspection must happen before output write")
        }

        override fun rename(uri: Uri, displayName: String): Uri = unexpectedGateway()

        override fun delete(uri: Uri): Boolean {
            gatewayCalls++
            deleteCalls++
            return deleteResult
        }

        override fun open(reference: MaskReference, operationId: String): OpenedMask {
            maskCalls++
            throw AssertionError("mask source must not be used")
        }

        override fun materialize(operationId: String, uri: Uri, expectedSize: Long?): StagedFile {
            stagingMaterializeCalls++
            return StagedFile(operationId, File("unused"), 0)
        }

        override fun openReader(stagedFile: StagedFile): RandomAccessReader {
            stagingOpenCalls++
            return InvalidReader()
        }

        override fun cleanup(operationId: String): Boolean {
            stagingCleanupCalls++
            return true
        }

        fun assertNotCalled() {
            assertEquals(0, gatewayCalls)
            assertEquals(0, maskCalls)
            assertEquals(0, stagingMaterializeCalls)
            assertEquals(0, stagingOpenCalls)
            assertEquals(0, stagingCleanupCalls)
            assertEquals(0, outputCalls)
            assertEquals(0, deleteCalls)
        }

        private fun <T> unexpectedGateway(): T {
            gatewayCalls++
            throw AssertionError("dependency should not be called")
        }
    }

    private open class InvalidReader : RandomAccessReader {
        open override val size: Long = 0

        override fun readFullyAt(offset: Long, target: ByteArray, targetOffset: Int, length: Int) {
            throw UnexpectedEof(offset, length)
        }

        override fun close() = Unit
    }

    private class NonSeekableReader : InvalidReader() {
        override val size: Long
            get() = throw PosixOperationException("pread", OsConstants.ESPIPE, IllegalStateException("pipe"))
    }

    private class SaveAsDependencies(
        private val sourceUri: Uri,
        initialSourceBytes: ByteArray,
        private val deleteResult: Boolean = true,
        private val sourceOpenFailure: Exception? = null,
        private val outputQueryResult: DocumentInfo? = null,
        private val outputQuery: ((Uri) -> DocumentInfo)? = null,
        extraFiles: Map<String, ByteArray> = emptyMap(),
        private val maskOpenFailure: Exception? = null,
    ) : DocumentGateway, MaskSource, StagingInputStore {
        private val files = mutableMapOf<String, ByteArray>(sourceUri.toString() to initialSourceBytes.copyOf()).apply {
            extraFiles.forEach { (key, value) -> put(key, value.copyOf()) }
        }
        var captureCalls = 0
            private set
        var queryCalls = 0
            private set
        var openReaderCalls = 0
            private set
        var openReadWriteCalls = 0
            private set
        var openOutputCalls = 0
            private set
        var renameCalls = 0
            private set
        var deleteCalls = 0
            private set
        var maskOpenCalls = 0
            private set
        var stagingMaterializeCalls = 0
            private set

        fun bytesOf(uri: Uri): ByteArray = files[uri.toString()]?.copyOf() ?: ByteArray(0)

        fun exists(uri: Uri): Boolean = files.containsKey(uri.toString())

        override fun captureDocument(uri: Uri): DocumentInfo {
            captureCalls++
            throw AssertionError("SAVE_AS output metadata must not call captureDocument")
        }

        override fun query(uri: Uri): DocumentInfo {
            queryCalls++
            return when {
                outputQuery != null -> outputQuery.invoke(uri)
                outputQueryResult != null -> outputQueryResult
                else -> DocumentInfo(uri, null, files[uri.toString()]?.size?.toLong(), "test")
            }
        }

        override fun probeInPlace(uri: Uri): AccessCapability = AccessCapability.SAVE_AS_ONLY("test")

        override fun openReader(uri: Uri): RandomAccessReader {
            openReaderCalls++
            if (uri == sourceUri && sourceOpenFailure != null) throw sourceOpenFailure
            val data = files[uri.toString()] ?: throw StorageFailure(StorageFailureKind.DOCUMENT_NOT_FOUND, "missing $uri")
            return MemoryHandle(data)
        }

        override fun openReadWrite(uri: Uri): RandomAccessFileHandle {
            openReadWriteCalls++
            throw AssertionError("SAVE_AS must not call openReadWrite")
        }

        override fun openOutput(uri: Uri): SequentialOutput {
            openOutputCalls++
            // Match AndroidDocumentGateway's "wt" truncation semantics on the synthetic in-memory copy.
            files[uri.toString()] = ByteArray(0)
            val buffer = java.io.ByteArrayOutputStream()
            return object : SequentialOutput {
                override fun write(source: ByteArray, offset: Int, length: Int) {
                    buffer.write(source, offset, length)
                }

                override fun sync() {
                    files[uri.toString()] = buffer.toByteArray()
                }

                override fun close() {
                    files[uri.toString()] = buffer.toByteArray()
                }
            }
        }

        override fun rename(uri: Uri, displayName: String): Uri {
            renameCalls++
            throw AssertionError("SAVE_AS must not rename source")
        }

        override fun delete(uri: Uri): Boolean {
            deleteCalls++
            if (deleteResult) files.remove(uri.toString())
            return deleteResult
        }

        override fun open(reference: MaskReference, operationId: String): OpenedMask {
            maskOpenCalls++
            if (maskOpenFailure != null) throw maskOpenFailure
            return when (reference) {
                is MaskReference.BuiltIn -> {
                    val definition = LegacyConstants.definition(reference.kind)
                    OpenedMask(
                        reader = MemoryHandle(LegacyConstants.JPG_HEADER.copyOf()),
                        descriptor = MaskDescriptor(
                            kind = reference.kind,
                            length = definition.length,
                            sha256 = definition.sha256,
                            defaultExtension = definition.defaultExtension,
                        ),
                    )
                }
                is MaskReference.Custom -> {
                    val bytes = files[reference.document.uri.toString()]
                        ?: throw StorageFailure(StorageFailureKind.DOCUMENT_NOT_FOUND, "missing mask")
                    val name = reference.document.displayName
                    val dot = name?.lastIndexOf('.') ?: -1
                    val ext = if (name != null && dot > 0 && dot < name.length) name.substring(dot) else ""
                    OpenedMask(
                        reader = MemoryHandle(bytes.copyOf()),
                        descriptor = MaskDescriptor(null, bytes.size, null, ext),
                    )
                }
            }
        }

        override fun materialize(operationId: String, uri: Uri, expectedSize: Long?): StagedFile {
            stagingMaterializeCalls++
            throw AssertionError("unexpected staging")
        }

        override fun openReader(stagedFile: StagedFile): RandomAccessReader = throw AssertionError("unexpected staging")

        override fun cleanup(operationId: String): Boolean = true
    }

    private class RenameFailureDependencies(
        private val failRename: Boolean = true,
    ) : DocumentGateway, MaskSource, StagingInputStore {
        val handle = MemoryHandle(byteArrayOf(0x11, 0x23, 0x47))
        var renameCalls = 0
            private set

        override fun captureDocument(uri: Uri): DocumentInfo = throw AssertionError("not used")

        override fun query(uri: Uri): DocumentInfo = throw AssertionError("not used")

        override fun probeInPlace(uri: Uri): AccessCapability = AccessCapability.IN_PLACE_READY

        override fun openReader(uri: Uri): RandomAccessReader = throw AssertionError("not used")

        override fun openReadWrite(uri: Uri): RandomAccessFileHandle = handle

        override fun openOutput(uri: Uri): SequentialOutput = throw AssertionError("not used")

        override fun rename(uri: Uri, displayName: String): Uri {
            renameCalls++
            if (failRename) {
                throw StorageFailure(StorageFailureKind.RENAME_FAILED, "provider rejects rename")
            }
            return Uri.parse("content://test/$displayName")
        }

        override fun delete(uri: Uri): Boolean = throw AssertionError("not used")

        override fun open(reference: MaskReference, operationId: String): OpenedMask {
            val definition = LegacyConstants.definition(BuiltInMask.JPG)
            return OpenedMask(
                reader = MemoryHandle(LegacyConstants.JPG_HEADER.copyOf()),
                descriptor = MaskDescriptor(
                    kind = BuiltInMask.JPG,
                    length = definition.length,
                    sha256 = definition.sha256,
                    defaultExtension = definition.defaultExtension,
                ),
            )
        }

        override fun materialize(operationId: String, uri: Uri, expectedSize: Long?): StagedFile =
            throw AssertionError("not used")

        override fun openReader(stagedFile: StagedFile): RandomAccessReader = throw AssertionError("not used")

        override fun cleanup(operationId: String): Boolean = throw AssertionError("not used")
    }

    private class MemoryHandle(initial: ByteArray) : RandomAccessFileHandle {
        private var bytes = initial.copyOf()
        private var logicalSize = initial.size

        fun snapshot(): ByteArray = bytes.copyOf(logicalSize)

        override val size: Long
            get() = logicalSize.toLong()

        override fun readFullyAt(offset: Long, target: ByteArray, targetOffset: Int, length: Int) {
            if (
                offset < 0 || targetOffset < 0 || length < 0 ||
                targetOffset > target.size - length || offset > logicalSize - length
            ) {
                throw UnexpectedEof(offset, length)
            }
            System.arraycopy(bytes, offset.toInt(), target, targetOffset, length)
        }

        override fun writeFullyAt(offset: Long, source: ByteArray, sourceOffset: Int, length: Int) {
            if (offset < 0 || sourceOffset < 0 || length < 0 || sourceOffset > source.size - length) {
                throw WriteFailure("invalid write")
            }
            val end = offset + length
            if (end > Int.MAX_VALUE) throw WriteFailure("test handle too large")
            if (end > bytes.size) bytes = bytes.copyOf(end.toInt())
            System.arraycopy(source, sourceOffset, bytes, offset.toInt(), length)
            if (end > logicalSize) logicalSize = end.toInt()
        }

        override fun truncate(newSize: Long) {
            if (newSize !in 0..Int.MAX_VALUE) throw WriteFailure("invalid truncate")
            logicalSize = newSize.toInt()
        }

        override fun sync() = Unit

        override fun close() = Unit
    }
}
