package com.apate.android.vault

import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.net.Uri
import android.os.ParcelFileDescriptor as Pfd
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.Executors
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class VaultInteropTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val area = File(context.cacheDir, "phase1-probe")
    private fun input(file: File) = Pfd.open(file, Pfd.MODE_READ_ONLY)
    private fun output(file: File) = Pfd.open(file, Pfd.MODE_CREATE or Pfd.MODE_READ_WRITE or Pfd.MODE_TRUNCATE)

    @Test fun nativeSupportIsOptionalForLegacyUsers() {
        assertFalse(loadVaultLibrary { throw UnsatisfiedLinkError() })
        assertFalse(loadVaultLibrary { throw SecurityException() })
        assertTrue(loadVaultLibrary { assertEquals("apate_jni", it) })
        assertTrue(Bridge.available)
    }

    @Test fun incompleteEnumerationAndFailedCleanup() {
        val extras = android.os.Bundle()
        requireComplete(extras)
        extras.putString(android.provider.DocumentsContract.EXTRA_ERROR,"simulated")
        assertEquals(7,(runCatching { requireComplete(extras) }.exceptionOrNull() as VaultFailure).code)
        val state = Cleanup(context, "probe-cleanup")
        val id = state.begin()
        state.finish(id, false)
        state.restore()
        assertTrue(Cleanup.warning.value)
        state.finish(state.begin(), true)
        assertTrue(Cleanup.warning.value)
        state.acknowledge()
        assertFalse(Cleanup.warning.value)
    }

    @Test fun cancelAndRevocation() {
        val id = Bridge.begin()
        val next = Bridge.begin()
        assertTrue(next > id)
        for (h in listOf(0L, -1L, id, id, next)) {
            assertEquals(0, Bridge.close(h))
            assertEquals(-16, Bridge.read(h, 1, 0, ByteArray(1), 0, 1))
            assertEquals(-16, Bridge.unlock(h, -1, byteArrayOf(1), 0, null))
            assertEquals(-16, Bridge.verify(h))
        }
    }

    @Test fun noWriteOnCallbackFailureOrDuplicate() {
        val file = File.createTempFile("synthetic", ".tmp", context.cacheDir)
        try {
            for (failure in listOf(7, 9, 15, 14)) {
                val rows = if (failure == 15) List(2) { Source("empty/", null) } else listOf(Source("one", null))
                val sources = object : Sources(rows,context.contentResolver) {
                    override fun open(index: Int): Int = when (failure) {
                        9 -> -9
                        14 -> input(file).detachFd()
                        else -> throw IOException()
                    }
                }
                Vault().use { v ->
                    val error = runCatching { output(file).use { v.create(it, sources, ByteArray(32)) } }.exceptionOrNull()
                    assertEquals(failure, (error as? VaultFailure)?.code)
                    assertEquals(0L, file.length())
                }
            }
        } finally { file.delete() }
    }

    private fun save(v: Vault, rows: List<Entry>, tag: String) {
        ZipOutputStream(File(area, "$tag.zip").outputStream().buffered()).use { zip ->
            for (e in rows) {
                zip.putNextEntry(ZipEntry(e.mapped + if (e.folder) "/" else ""))
                if (!e.folder) v.write(e, zip)
                zip.closeEntry()
            }
        }
    }

    @Test fun fromIsolatedCli() {
        assumeTrue(File(area, "foreign.apate").isFile)
        val arc = File(area, "foreign.apate")
        val invalid = ByteArray(19) { 3 }
        Vault().use { v ->
            val ex = runCatching { input(arc).use { v.unlock(it, invalid, false) } }.exceptionOrNull()
            assertEquals(3, (ex as? VaultFailure)?.code)
            assertTrue(invalid.all { it.toInt() == 0 })
        }
        Vault().use { v ->
            var allowed = true
            val count = input(arc).use { v.unlock(it, File(area,"rk").readBytes(), true, ReadGrant { allowed }) }
            val item = v.entries(count).first { !it.folder }
            allowed = false
            assertEquals(-9, Bridge.read(v.id, item.id, 0, ByteArray(1), 0, 1))
            allowed = true
            assertTrue(Bridge.checkAccess(v.id) < 0)
            assertTrue(Bridge.verify(v.id) < 0)
            assertTrue(runCatching { v.write(item, java.io.ByteArrayOutputStream()) }.isFailure)
        }
        for (check in listOf("read", "verify", "publish")) Vault().use { v ->
            var remaining = Int.MAX_VALUE
            val grant = ReadGrant { --remaining >= 0 }
            val count = input(arc).use { v.unlock(it, File(area,"pw").readBytes(), false, grant) }
            val item = v.entries(count).first { it.path.endsWith("block.bin") }
            val untouched = ByteArray(30) { 42 }
            remaining = if (check == "publish") 0 else 1
            val code = when (check) {
                "read" -> Bridge.read(v.id, item.id, 1, untouched, 0, untouched.size)
                "verify" -> Bridge.verify(v.id)
                else -> Bridge.checkAccess(v.id)
            }
            assertTrue(code < 0)
            assertTrue(untouched.all { it == 42.toByte() })
            remaining = Int.MAX_VALUE
            assertTrue(Bridge.page(v.id, 0, ByteArray(1024)) < 0)
        }
        for (key in listOf(false,true)) Vault().use { v ->
            val tag = if (key) "rk" else "pw"
            val secret = File(area, tag).readBytes()
            val count = input(arc).use { v.unlock(it, secret, key) }
            assertTrue(secret.all { it.toInt() == 0 })
            val rows = v.entries(count)
            assertEquals(count, rows.size)
            val item = rows.single { it.path.endsWith("block.bin") }
            val b = ByteArray(65536)
            assertEquals(-4, Bridge.read(v.id, item.id, -1, b, 0, 1))
            assertEquals(-4, Bridge.read(v.id, item.id, 0, b, 0, -1))
            for (pos in listOf(0L,65535L,65536L,65537L,item.length-1)) {
                assertEquals(1, v.read(item, pos, b, 0, 1))
                assertEquals((pos % 251L).toByte(), b[0])
            }
            assertEquals(0, v.read(item, item.length, b, 0, 1))
            assertEquals(-4, Bridge.read(v.id, item.id, item.length+1, b, 0, 1))
            v.verify()
            save(v, listOf(item), "$tag-selected")
            save(v, rows, "$tag-all")
            val picture = rows.first { it.isPhoto && it.length > 10 }
            photo(v,picture,512)!!.recycle()
            val movie = rows.first { it.isVideo }
            MediaMetadataRetriever().use { r ->
                r.setDataSource(VideoSource(v, movie))
                for (t in listOf(0L, 1_400_000L, 2_800_000L)) {
                    r.getFrameAtTime(t, MediaMetadataRetriever.OPTION_CLOSEST)!!.recycle()
                }
            }
            val player = MediaPlayer()
            try {
                val sought = CountDownLatch(1)
                player.setOnSeekCompleteListener { sought.countDown() }
                player.setDataSource(VideoSource(v, movie))
                player.prepare()
                player.start()
                player.seekTo(1700)
                assertTrue(sought.await(6, TimeUnit.SECONDS))
            } finally { player.release() }
            val old = v.id
            val pool = Executors.newFixedThreadPool(4)
            val start = CountDownLatch(4)
            try {
                val futures = List(4) {
                    pool.submit {
                        val buf = ByteArray(65536)
                        start.countDown()
                        repeat(150) {
                            val n = Bridge.read(old, item.id, 0, buf, 0, buf.size)
                            assertTrue(n == 65536 || n == -16 || n == -5)
                        }
                    }
                }
                assertTrue(start.await(10, TimeUnit.SECONDS))
                v.close()
                futures.forEach { it.get(10, TimeUnit.SECONDS) }
                assertEquals(-16, Bridge.read(old, item.id, 0, b, 0, 1))
            } finally { pool.shutdownNow() }
        }
    }

    // The host supplies only synthetic inputs and compares the ZIP with an
    // independent inventory. No dependency on a source directory or old session.
    @Test fun recoverFixture() {
        val archive = File(area, "fixture.apate")
        assumeTrue(archive.isFile)
        val key = File(area, "rk").isFile
        val credential = File(area, if (key) "rk" else "pw")
        Vault().use { v ->
            val count = input(archive).use { v.unlock(it, credential.readBytes(), key) }
            val rows = v.entries(count)
            assertEquals(count, rows.size)
            v.verify()
            rows.firstOrNull { it.isPhoto && it.id < 0 }?.let {
                requireNotNull(photo(v, it, 256)).recycle()
            }
            save(v, rows, "fixture")
        }
    }

    // Optional host-supplied synthetic scale probe. No paths or file data in metrics.
    @Test fun measureFixture() {
        val arc = File(area, "scale.apate")
        assumeTrue(arc.isFile)
        val metrics = File(area, "metrics")
        repeat(2) { run ->
            Vault().use { v ->
                val start = System.nanoTime()
                val count = input(arc).use { v.unlock(it, File(area, "pw").readBytes(), false) }
                val opened = System.nanoTime()
                val rows = v.entries(count)
                val listed = System.nanoTime()
                val first = rows.first { !it.folder }
                if (first.isVideo) {
                    MediaMetadataRetriever().use { m ->
                        m.setDataSource(VideoSource(v, first))
                        val duration = requireNotNull(m.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)).toLong()
                        for (ms in listOf(0L, duration / 2, duration - 1200)) {
                            val t = System.nanoTime()
                            requireNotNull(m.getFrameAtTime(ms * 1000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)).recycle()
                            metrics.appendText("frame_ms=" + (System.nanoTime() - t) / 1000000 + " ")
                        }
                    }
                } else {
                    val photos = rows.filter { it.isPhoto }
                    assertTrue(photos.size >= 100)
                    for (item in photos.take(48)) requireNotNull(photo(v, item, 112)).recycle()
                    requireNotNull(photo(v, photos.last(), 512)).recycle()
                }
                val done = System.nanoTime()
                val peak = File("/proc/self/status").useLines { lines ->
                    lines.first { it.startsWith("VmHWM:") }.substringAfter(':').trim()
                }
                metrics.appendText("run=$run rows=$count bytes=${arc.length()} unlock_ms=${(opened-start)/1000000} " +
                    "list_ms=${(listed-opened)/1000000} media_ms=${(done-listed)/1000000} rss_peak=$peak\n")
            }
        }
    }

    @Test fun createForOtherReaders() {
        val root = File(area,"Mixed")
        assumeTrue(root.isDirectory)
        val rows = root.walkTopDown().map {
            Source(it.relativeTo(area).path + if (it.isDirectory) "/" else "", if (it.isDirectory) null else Uri.fromFile(it))
        }.toList()
        val arc = File(area,"android.apate")
        Vault().use { v ->
            val key = output(arc).use { v.create(it, Sources(rows,context.contentResolver), File(area,"pw").readBytes()) }
            File(area,"handoff").writeText(key)
        }
        val damaged = File(area,"damaged.apate")
        arc.copyTo(damaged, true)
        java.io.RandomAccessFile(damaged, "rw").use { f ->
            val last = f.length() - 1
            f.seek(last)
            val old = f.read()
            f.seek(last)
            f.write(old xor 1)
        }
        Vault().use { v ->
            input(damaged).use { v.unlock(it, File(area,"handoff").readBytes(), true) }
            assertTrue(runCatching { v.verify() }.exceptionOrNull() is VaultFailure)
        }
        // Recheck the authenticated prefix even if this session already listed it.
        for (offset in listOf(0L, 145L)) {
            arc.copyTo(damaged, true)
            Vault().use { v ->
                input(damaged).use { v.unlock(it, File(area,"handoff").readBytes(), true) }
                java.io.RandomAccessFile(damaged, "rw").use { f ->
                    f.seek(offset)
                    val old = f.read()
                    f.seek(offset)
                    f.write(old xor 1)
                }
                assertTrue(runCatching { v.verify() }.exceptionOrNull() is VaultFailure)
            }
        }
        damaged.delete()
    }
}
