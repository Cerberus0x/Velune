package com.apate.android.vault

import android.net.Uri
import android.provider.DocumentsContract as Docs
import android.os.ParcelFileDescriptor as Pfd
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Only runs with the isolated host harness and synthetic data in its private cache. */
class CoverInteropTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val root = File(context.cacheDir, "cover-check")
    private fun input(file: File) = Pfd.open(file, Pfd.MODE_READ_ONLY)
    private fun out(file: File) = Pfd.open(file, Pfd.MODE_CREATE or Pfd.MODE_READ_WRITE)
    private fun digest(file: File): ByteArray {
        val sha = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { stream ->
            val buf = ByteArray(65536)
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                sha.update(buf, 0, n)
            }
        }
        return sha.digest()
    }
    @Test fun sevenTemplates() {
        val tree = File(root, "Mixed")
        assumeTrue(tree.isDirectory)
        val pass = File(root, "pw")
        val arc = File(root, "phone.$STANDARD_SUFFIX")
        val rows = tree.walkTopDown().map {
            Source(it.relativeTo(root).path + if (it.isDirectory) "/" else "", if (it.isDirectory) null else Uri.fromFile(it))
        }.toList()
        val key = Vault().use { v ->
            out(arc).use { v.create(it, Sources(rows, context.contentResolver), pass.readBytes()) }
        }
        File(root, "rk").writeText(key)
        val before = digest(arc)
        for (suffix in coverTypes) {
            val dest = File(root, "copy.$suffix")
            context.withCoverInputs(Uri.fromFile(arc), null, suffix) { src, cover ->
                val plan = Vault().use { it.coverPlan(src, cover) }
                assertEquals(suffix, plan.suffix)
                assertEquals(arc.length(), plan.snapshot)
                assertTrue(plan.total > plan.snapshot)
                Vault().use { v ->
                    var last = -1
                    out(dest).use { target ->
                        v.writeCover(src, cover, target, plan) { n ->
                            check(n in 0..100 && n >= last)
                            last = n
                        }
                    }
                    assertEquals(100, last)
                    assertEquals(plan.total, dest.length())
                    val count = input(dest).use { v.unlock(it, pass.readBytes(), false, ReadGrant { true }) }
                    assertEquals(rows.size, count)
                    v.verify()
                    assertEquals(0, Bridge.checkAccess(v.id))
                }
                Vault().use { v ->
                    val count = input(dest).use { v.unlock(it, key.toByteArray(), true) }
                    v.verify()
                    val row = v.entries(count).single { it.path.endsWith("/range.bin") }
                    assertArrayEquals(digest(File(tree,"range.bin")), row.sha)
                }
                val saved = digest(dest)
                val probe = File(root, "probe")
                try {
                    var allowed = true
                    val grant = ReadGrant { allowed }
                    Vault().use { v ->
                        out(probe).use { t ->
                            val ex = runCatching { v.writeCover(src, cover, t, plan, grant) { allowed = false } }.exceptionOrNull()
                            assertTrue(ex is VaultFailure && ex.code in listOf(5, 9, 16))
                        }
                    }
                } finally { assertTrue(probe.delete()) }
                if (suffix == "jpg") {
                    val replacement = File(root, "changed")
                    try {
                        arc.copyTo(replacement)
                        java.io.RandomAccessFile(replacement, "rw").use { f ->
                            val pos = f.length() - 1
                            f.seek(pos)
                            val b = f.read()
                            f.seek(pos)
                            f.write(b xor 1)
                        }
                        input(replacement).use { other ->
                            Vault().use { v ->
                                val changed = v.coverPlan(other, cover)
                                assertEquals(plan.total, changed.total)
                                assertNotEquals(plan, changed)
                                assertNotEquals(plan.sourceHash, changed.sourceHash)
                                assertEquals(plan.coverHash, changed.coverHash)
                            }
                        }
                    } finally { assertTrue(replacement.delete()) }
                }
                Vault().use { v ->
                    out(dest).use { t ->
                        val e = runCatching { v.writeCover(src, cover, t, plan) {} }.exceptionOrNull()
                        assertEquals(14, (e as? VaultFailure)?.code)
                    }
                }
                assertArrayEquals(saved, digest(dest))
                Vault().use { v ->
                    val partial = File(root, "cancel")
                    try {
                        out(partial).use { t ->
                            val e = runCatching { v.writeCover(src, cover, t, plan) { v.close() } }.exceptionOrNull()
                            assertTrue(e is VaultFailure && e.code in listOf(5, 16))
                        }
                    } finally { assertTrue(partial.delete()) }
                }
                assertArrayEquals(before, digest(arc))
            }
        }
        context.withCoverInputs(Uri.fromFile(arc), Uri.fromFile(File(root,"copy.jpg")), "png") { src, cover ->
            Vault().use { assertTrue(runCatching { it.coverPlan(src, cover) }.isFailure) }
        }
    }

    @Test fun cancellationBetweenLastCheckAndPublication() {
        Vault().use { v ->
            v.checkAccess()
            assertTrue(v.cancelBeforePublication())
            val e = runCatching { v.beginPublication() }.exceptionOrNull()
            assertEquals(5, (e as? VaultFailure)?.code)
        }
        Vault().use { v ->
            v.checkAccess()
            v.beginPublication()
            assertFalse(v.cancelBeforePublication())
            v.checkAccess()
        }
    }

    // This opt-in test asks the emulator's system picker for a synthetic tree.
    // Never infer a grant from a path or adopt shell permissions.
    @Test fun localPickerPublication() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("syntheticPicker") == "C3")
        val gate = java.util.concurrent.ArrayBlockingQueue<Uri>(1)
        androidx.test.core.app.ActivityScenario.launch(VaultActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val picker = activity.activityResultRegistry.register("test-picker",
                    androidx.activity.result.contract.ActivityResultContracts.OpenDocumentTree()) {
                    if (it != null) gate.offer(it)
                }
                picker.launch(null)
            }
            val tree = requireNotNull(gate.poll(110, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals("com.android.externalstorage.documents", tree.authority)
            val id = Docs.getTreeDocumentId(tree)
            assertEquals("primary:Documents/ApateC3", id)
            val resolver = context.contentResolver
            fun children(): Map<String, Uri> = requireNotNull(resolver.query(
                Docs.buildChildDocumentsUriUsingTree(tree, id),
                arrayOf("document_id", "_display_name"), null, null, null
            )).use { c ->
                buildMap {
                    while (c.moveToNext()) put(c.getString(1), Docs.buildDocumentUriUsingTree(tree, c.getString(0)))
                }
            }
            val dir = java.nio.file.Files.createTempDirectory(context.cacheDir.toPath(), "saf-c3").toFile()
            try {
                val pass = java.util.UUID.randomUUID().toString().toByteArray()
                val data = File(dir, "object").apply { writeBytes(ByteArray(161000) { it.toByte() }) }
                val src = File(dir, "synthetic.apate")
                Vault().use { v -> out(src).use { v.create(it, Sources(listOf(
                    Source("object", Uri.fromFile(data))), resolver), pass.copyOf()) } }
                val original = digest(src)
                val cleanup = Cleanup(context, "c3-test")
                val initial = children()
                fun save(ext: String, fault: String) {
                    val file = File(dir, "input.$ext")
                    context.assets.open("covers/moon.$ext").use { input ->
                        file.outputStream().use { input.copyTo(it) }
                    }
                    val coverHash = digest(file)
                    val previous = children()
                    context.withCoverInputs(Uri.fromFile(src), Uri.fromFile(file), "mp4") { source, custom ->
                        Vault().use { v ->
                            var access = true
                            val grant = ReadGrant { access }
                            val plan = v.coverPlan(source, custom, grant)
                            assertEquals(ext, plan.suffix)
                            fun alter(fd: java.io.FileDescriptor) {
                                // Toggle one byte inside the PDF's public drawing stream.
                                val buf = ByteArray(512)
                                val n = android.system.Os.pread(fd, buf, 0, buf.size, 0)
                                val index = String(buf, 0, n, Charsets.ISO_8859_1).indexOf("stream\n") + 7
                                check(index >= 7)
                                buf[index] = (buf[index].toInt() xor 1).toByte()
                                assertEquals(1, android.system.Os.pwrite(fd, buf, index, 1, index.toLong()))
                            }
                            if (fault == "source") java.io.RandomAccessFile(file, "rw").use {
                                alter(it.fd)
                                val changed = v.coverPlan(source, custom, grant)
                                assertEquals(plan.total, changed.total)
                                assertNotEquals(plan, changed)
                            }
                            var entered = false
                            val result = runCatching {
                                Documents(resolver, v, cleanup).saveCover(tree, source, custom, plan,
                                    if (fault == "credential") ByteArray(12) else pass.copyOf(), false, grant) { stage ->
                                    if (stage == 101 && fault == "reopen") {
                                        val tmp = (children() - previous.keys).values.single()
                                        requireNotNull(resolver.openFileDescriptor(tmp, "rw")).use { alter(it.fileDescriptor) }
                                    }
                                    if (stage == 101 && fault == "revoke") access = false
                                    if (stage == 102 && fault == "cancel") assertTrue(v.cancelBeforePublication())
                                    if (stage == 103) {
                                        entered = true
                                        assertFalse(v.cancelBeforePublication())
                                        if (fault == "rename") throw VaultFailure(7)
                                    }
                                }
                            }
                            val added = children() - previous.keys
                            if (fault == "ok") {
                                assertTrue(entered)
                                val name = result.getOrThrow()
                                assertTrue(name.endsWith(".$ext"))
                                assertEquals(setOf(name), added.keys)
                                val saved = added.getValue(name)
                                Vault().use { reader ->
                                    requireNotNull(resolver.openFileDescriptor(saved, "r")).use {
                                        assertEquals(1, reader.unlock(it, pass.copyOf(), false))
                                        reader.verify()
                                        assertArrayEquals(digest(data), reader.entries(1).single().sha)
                                    }
                                }
                                assertTrue(Docs.deleteDocument(resolver, saved))
                            } else {
                                val error = result.exceptionOrNull()
                                assertTrue("$fault $error", error is VaultFailure)
                                val code = (error as VaultFailure).code
                                assertEquals(fault, when (fault) {
                                    "source", "reopen" -> 12
                                    "revoke" -> 9
                                    "credential" -> 3
                                    "rename" -> 7
                                    "cancel" -> 16 // the closed JNI session rejects checkAccess
                                    else -> error("unexpected scenario")
                                }, code)
                                assertEquals(fault == "rename", entered)
                                assertTrue(added.isEmpty())
                            }
                        }
                    }
                    assertArrayEquals(original, digest(src))
                    if (fault != "source") assertArrayEquals(coverHash, digest(file))
                    assertEquals(initial, children())
                }
                coverTypes.forEach { save(it, "ok") }
                listOf("source", "reopen", "cancel", "revoke", "credential", "rename").forEach { save("pdf", it) }
                pass.fill(0)
            } finally { dir.deleteRecursively() }
        }
    }
}
