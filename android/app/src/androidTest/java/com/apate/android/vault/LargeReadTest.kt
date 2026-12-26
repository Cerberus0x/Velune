package com.apate.android.vault

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.OutputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Optional host-generated synthetic fixture in private emulator cache. */
class LargeReadTest {
    @Test fun authenticatedSequentialRead() {
        val base = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "lf-size")
        val archive = File(base, "foreign")
        assumeTrue(archive.isFile)
        val expected = File(base, "digest").readBytes()
        assertEquals(32, expected.size)
        for (recovery in listOf(false, true)) {
            Vault().use { vault ->
                val secret = File(base, if (recovery) "rk" else "pw").readBytes()
                val count = ParcelFileDescriptor.open(archive, ParcelFileDescriptor.MODE_READ_ONLY).use {
                    vault.unlock(it, secret, recovery)
                }
                assertTrue(secret.all { it.toInt() == 0 })
                val item = vault.entries(count).single { it.path.endsWith("large.bin") }
                assertEquals(1L shl 30, item.length)
                vault.verify()
                val digest = MessageDigest.getInstance("SHA-256")
                val discard = object : OutputStream() {
                    override fun write(b: Int) = Unit
                    override fun write(b: ByteArray, off: Int, len: Int) = Unit
                }
                DigestOutputStream(discard, digest).use { vault.write(item, it) }
                assertArrayEquals(expected, digest.digest())
            }
        }
    }
}
