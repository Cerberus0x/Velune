package com.apate.android.vault

import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor as Pfd
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class PersonalCoverTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val context = inst.targetContext
    @get:Rule val rule = createEmptyComposeRule()
    private fun out(f: File) = Pfd.open(f, Pfd.MODE_READ_WRITE or Pfd.MODE_CREATE)
    private fun input(f: File) = Pfd.open(f, Pfd.MODE_READ_ONLY)
    private fun fixture(dir: File) = File(dir,"Clouds.jpg").apply {
        writeBytes(inst.context.assets.open("progressive.jpg").use { it.readBytes() })
    }

    @Test fun progressiveAndCameraJpegs() {
        val dir = kotlin.io.path.createTempDirectory(context.cacheDir.toPath(),"photos").toFile()
        try {
            val photo = fixture(dir)
            val original = photo.readBytes()
            val archive = File(dir, "photo.apate")
            val password = java.util.UUID.randomUUID().toString()
            val key = Vault().use { v ->
                out(archive).use { v.create(it, Sources(listOf(Source("Clouds.jpg", Uri.fromFile(photo))),
                    context.contentResolver, context), password.toByteArray()) }
            }
            val baseline = context.assets.open("covers/moon.jpg").use { it.readBytes() }
            val bad = File(dir,"bad.jpg").apply { writeBytes(byteArrayOf(-1,-40,-1,1,2,3,4,5,6,7)) }
            val webp = java.io.ByteArrayOutputStream().also { out ->
                val sample = android.graphics.BitmapFactory.decodeByteArray(baseline, 0, baseline.size)
                @Suppress("DEPRECATION")
                assertTrue(sample.compress(android.graphics.Bitmap.CompressFormat.WEBP, 90, out))
                sample.recycle()
            }.toByteArray()
            val cases = listOf(baseline, original, baseline + "camera motion trailer".toByteArray(), webp)
            for ((i, bytes) in cases.withIndex()) {
                val file = File(dir,"cover$i.jpg").apply { writeBytes(bytes) }
                val output = File(dir,"saved$i.jpg")
                val preview = context.loadCoverThumbnail(Uri.fromFile(file))
                assertEquals(file.name, preview.label)
                assertNotNull(preview.bitmap)
                input(archive).use { src -> input(file).use { cover ->
                    fun <T> run(block: (Vault,Pfd,CoverPlan) -> T) = Vault().use { v ->
                        context.withPlannedCover(v,src,cover,true,ReadGrant { true }) { fd,plan -> block(v,fd,plan) }
                    }
                    val plan = run { _,_,plan -> plan }
                    assertEquals(i >= 2, plan.originalHash != null)
                    run { v,fd,again ->
                        assertEquals(plan,again)
                        out(output).use { v.writeCover(src,fd,it,again) {} }
                    }
                } }
                input(output).use { assertTrue(it.alreadyWrapped()) }
                for ((token,recovery) in listOf(password to false, key to true)) Vault().use { v ->
                    val count = input(output).use { v.unlock(it, token.toByteArray(), recovery) }
                    val entry = v.entries(count).single()
                    val saved = java.io.ByteArrayOutputStream()
                    v.write(entry, saved)
                    assertArrayEquals(original,saved.toByteArray())
                    v.verify()
                }
                assertArrayEquals(bytes,file.readBytes())
            }
            fun rejected(source: File,cover: File) = input(source).use { src -> input(cover).use { fd ->
                Vault().use { v ->
                    val error = runCatching { context.withPlannedCover(v,src,fd,true,null) { _,_ -> } }.exceptionOrNull()
                    assertTrue(error.toString(),error is CoverInputError)
                    (error as CoverInputError).hint
                }
            } }
            assertTrue(rejected(photo,photo).contains(".velune"))
            assertFalse(rejected(archive,bad).contains(".velune"))
            assertTrue(rejected(archive,File(dir,"saved0.jpg")).contains("已有加密文件"))
            assertArrayEquals(original,photo.readBytes())
        } finally { dir.deleteRecursively() }
    }

    @Test fun pipeFromPhotoPicker() {
        val bytes = inst.context.assets.open("progressive.jpg").use { it.readBytes() }
        val (reader, writer) = Pfd.createPipe()
        val producer = kotlin.concurrent.thread {
            Pfd.AutoCloseOutputStream(writer).use { it.write(bytes) }
        }
        reader.use {
            context.withSeekableInput(it) { copy ->
                assertTrue(copy.isJpeg())
                assertArrayEquals(bytes, copy.prefixBytes(bytes.size))
            }
        }
        producer.join()
    }

    @Test fun syntheticCoverMatrix() {
        val expected = InstrumentationRegistry.getArguments().getString("mediaCount")?.toInt() ?: return
        val files = context.cacheDir.resolve("media").listFiles()!!.filter { it.extension != "txt" }.sortedBy { it.name }
        assertEquals(expected, files.size)
        val dir = kotlin.io.path.createTempDirectory(context.cacheDir.toPath(), "matrix").toFile()
        try {
            val photo = fixture(dir)
            val archive = File(dir, "photo.apate")
            val password = java.util.UUID.randomUUID().toString()
            Vault().use { v ->
                out(archive).use { v.create(it, Sources(listOf(Source("Clouds.jpg", Uri.fromFile(photo))),
                    context.contentResolver, context), password.toByteArray()) }
            }
            for (file in files) {
                val saved = File(dir, file.name)
                try {
                    input(archive).use { src -> input(file).use { cover -> Vault().use { v ->
                        context.withPlannedCover(v, src, cover, true, null) { fd, plan ->
                            assertNull(file.name, plan.originalHash)
                            out(saved).use { v.writeCover(src, fd, it, plan) {} }
                        }
                    } } }
                    Vault().use { v ->
                        val count = input(saved).use { v.unlock(it, password.toByteArray(), false) }
                        val copy = java.io.ByteArrayOutputStream()
                        v.write(v.entries(count).single(), copy)
                        assertArrayEquals(file.name, photo.readBytes(), copy.toByteArray())
                        v.verify()
                    }
                } catch (e: Exception) { throw AssertionError(file.name, e) }
                saved.delete()
            }
        } finally { dir.deleteRecursively() }
    }

    @Test fun customMediaPreviews() {
        val dir = kotlin.io.path.createTempDirectory(context.cacheDir.toPath(),"media").toFile()
        try {
            for (type in coverTypes) {
                val file = File(dir, "travel.$type")
                context.assets.open("covers/moon.$type").use { input ->
                    file.outputStream().use { input.copyTo(it) }
                }
                val detail = context.loadCoverThumbnail(Uri.fromFile(file))
                assertEquals(file.name, detail.label)
                assertNotNull(type, detail.bitmap)
                detail.bitmap?.recycle()
            }
        } finally { dir.deleteRecursively() }
    }

    @Test fun tallCoverStaysAboveActions() {
        val photo = File(context.cacheDir, "Tall.jpg")
        try {
            val bitmap = android.graphics.Bitmap.createBitmap(96, 4608, android.graphics.Bitmap.Config.ARGB_8888)
            bitmap.eraseColor(android.graphics.Color.CYAN)
            photo.outputStream().use { assertTrue(bitmap.compress(android.graphics.Bitmap.CompressFormat.JPEG, 96, it)) }
            bitmap.recycle()
            val intent = Intent(context, VaultActivity::class.java).putExtra(VaultActivity.MODE, 2)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ActivityScenario.launch<VaultActivity>(intent).use { scene ->
                scene.onActivity { it.selectCover(Uri.fromFile(photo)) }
                rule.waitUntil(6000) { rule.onAllNodesWithContentDescription("自选封面预览").fetchSemanticsNodes().isNotEmpty() }
                val picture = rule.onNodeWithContentDescription("自选封面预览").getUnclippedBoundsInRoot()
                val next = rule.onNodeWithText("更换封面").getUnclippedBoundsInRoot()
                assertTrue((picture.bottom - picture.top).value in 110f..237f)
                assertTrue(picture.bottom <= next.top)
                rule.onNodeWithText("选择已加密的 .velune 文件").performScrollTo().assertIsDisplayed()
                rule.onNodeWithText("还没加密？先选文件").performScrollTo().assertHasClickAction()
            }
        } finally { photo.delete() }
    }

    @Test fun measuredProgressAndCancel() {
        val dir = kotlin.io.path.createTempDirectory(context.cacheDir.toPath(),"meter").toFile()
        try {
            val photo = File(dir,"sample.bin").apply { outputStream().use { stream ->
                val block = ByteArray(1024 * 1024) { it.toByte() }
                repeat(12) { stream.write(block) }
            } }
            val archive = File(dir, "sample.velune")
            val phases = mutableMapOf<Int, Long>()
            val totals = mutableMapOf<Int, Long>()
            val observer = WorkProgress { phase, done, total ->
                assertTrue(done >= (phases[phase] ?: 0))
                phases[phase] = done
                totals[phase] = total
            }
            val sources = Sources(listOf(Source("sample.bin", Uri.fromFile(photo))), context.contentResolver)
            val pass = java.util.UUID.randomUUID().toString()
            Vault().use { v ->
                val key = out(archive).use { v.create(it,sources,pass.toByteArray(),observer) }
                input(archive).use { v.unlock(it,key.toByteArray(),true) }
                v.verify(observer)
            }
            assertEquals(listOf(0,1,2,3), phases.keys.toList())
            for (phase in 1..3) {
                assertEquals(photo.length(),phases[phase])
                assertEquals(phases[phase],totals[phase])
            }
            Vault().use { v ->
                val stopped = runCatching {
                    out(File(dir,"stop.partial")).use { fd ->
                        v.create(fd,sources,pass.toByteArray()) { phase, done, _ ->
                            if (phase == 1 && done > 0) v.cancelBeforePublication()
                        }
                    }
                }.exceptionOrNull()
                assertTrue(stopped is VaultFailure)
                assertEquals(0L,v.id)
            }
        } finally { dir.deleteRecursively() }
    }

    @Test fun previewAndSwitching() {
        val dir = kotlin.io.path.createTempDirectory(context.cacheDir.toPath(),"previews").toFile()
        try {
            val photo = fixture(dir)
            val second = File(dir,"Coast.jpg").apply {
                writeBytes(context.assets.open("covers/moon.jpg").use { it.readBytes() })
            }
            val intent = Intent(context, VaultActivity::class.java).putExtra(VaultActivity.MODE, 2)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ActivityScenario.launch<VaultActivity>(intent).use { scene ->
                fun awaitText(value: String) {
                    rule.waitUntil(6000) { rule.onAllNodesWithText(value).fetchSemanticsNodes().isNotEmpty() }
                }
                scene.onActivity { it.selectInput(Uri.fromFile(photo)) }
                awaitText("用作封面")
                rule.onNodeWithText("用作封面").performClick()
                awaitText(photo.name)
                rule.onNodeWithContentDescription("自选封面预览").assertIsDisplayed()
                scene.onActivity { it.selectCover(Uri.fromFile(second)) }
                awaitText(second.name)
                rule.onNodeWithText(photo.name).assertDoesNotExist()
                rule.onNodeWithContentDescription("自选封面预览").assertIsDisplayed()
                if (InstrumentationRegistry.getArguments().getString("syntheticScreen") == "yes") {
                    scene.onActivity { activity ->
                        val view = activity.window.decorView
                        val bitmap = android.graphics.Bitmap.createBitmap(view.width, view.height, android.graphics.Bitmap.Config.ARGB_8888)
                        view.draw(android.graphics.Canvas(bitmap))
                        context.cacheDir.resolve("synthetic-cover.png").outputStream().use {
                            bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)
                        }
                        bitmap.recycle()
                    }
                }
                rule.onNodeWithText("换用内置封面").performClick()
                rule.onNodeWithText("PNG").performScrollTo().performClick()
                awaitText("内置封面 · PNG")
                rule.onNodeWithText(second.name).assertDoesNotExist()
                scene.onActivity { it.selectInput(Uri.fromFile(photo)) }
                awaitText("加密照片")
                rule.onNodeWithText("加密照片").performClick()
                awaitText("加密文件")
                rule.onNodeWithText("已选 1 个文件 · 重选").assertExists()
            }
        } finally { dir.deleteRecursively() }
    }
}
