package com.apate.android.vault

import android.net.Uri
import android.os.ParcelFileDescriptor as Pfd
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Paired with verification/velune-suffix.cjs on the isolated emulator. */
class SuffixInteropTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val dir = context.cacheDir.resolve("suffix-check")
    private val sample = dir.resolve("sample.bin")
    private val password get() = dir.resolve("pw").readBytes()

    @Test fun createStandard() {
        assumeTrue(sample.isFile)
        assertEquals("velune", STANDARD_SUFFIX)
        val file = File(dir, "android.$STANDARD_SUFFIX")
        val sources = Sources(listOf(Source(sample.name, Uri.fromFile(sample))), context.contentResolver)
        Vault().use { v ->
            Pfd.open(file, Pfd.MODE_CREATE or Pfd.MODE_READ_WRITE or Pfd.MODE_TRUNCATE).use {
                v.create(it, sources, password)
            }
        }
    }

    @Test fun readAll() {
        assumeTrue(sample.isFile)
        for (name in listOf("android.velune", "web.velune", "offline.velune", "cli.velune", "old.apate")) {
            val file = File(dir, name)
            assertTrue(name, file.isFile)
            Vault().use { v ->
                val count = Pfd.open(file, Pfd.MODE_READ_ONLY).use { v.unlock(it, password, false) }
                v.verify()
                val entry = v.entries(count).single()
                assertEquals(sample.name, entry.path)
                val bytes = ByteArrayOutputStream()
                v.write(entry, bytes)
                assertArrayEquals(name, sample.readBytes(), bytes.toByteArray())
            }
        }
    }
}
