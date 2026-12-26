package com.apate.android.vault

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicLong

/** JNI returns non-negative counts or a negated, stable core status code. */
internal fun interface WorkProgress { fun update(phase: Int, done: Long, total: Long) }
internal fun interface ReadGrant { fun valid(): Boolean }

// AndroidX also packages libraries for other ABIs. V1 must remain available
// even when this process cannot load the optional V2 native reader.
internal fun loadVaultLibrary(load: (String) -> Unit): Boolean = try {
    load("apate_jni")
    true
} catch (_: UnsatisfiedLinkError) {
    false
} catch (_: SecurityException) {
    false
}

internal object Bridge {
    val available = loadVaultLibrary(System::loadLibrary)
    external fun begin(): Long
    external fun close(id: Long): Int
    external fun unlock(id: Long, fd: Int, secret: ByteArray, recovery: Int, grant: ReadGrant?): Int
    external fun create(id: Long, fd: Int, sources: Sources, paths: Array<String>, secret: ByteArray, key: ByteArray, progress: WorkProgress?): Int
    external fun outer(id: Long, source: Int, cover: Int, target: Int, expected: Long,
                       sizes: LongArray, progress: SaveProgress?, grant: ReadGrant?): Int
    external fun page(id: Long, start: Int, out: ByteArray): Int
    external fun read(id: Long, item: Long, position: Long, buffer: ByteArray, start: Int, count: Int): Int
    external fun verify(id: Long, progress: WorkProgress? = null): Int
    external fun checkAccess(id: Long): Int
}

internal class VaultFailure(val code: Int) : IOException()
internal fun Int.checked(): Int = also { if (it < 0) throw VaultFailure(-it) }

internal data class Source(val path: String, val uri: Uri?)
internal open class Sources(val entries: List<Source>, private val resolver: ContentResolver,
                            private val context: android.content.Context? = null) {
    // Called twice per file. A fresh descriptor is transferred, never the caller's original.
    open fun open(index: Int): Int = try {
        val uri = requireNotNull(entries[index].uri)
        if (context == null) resolver.openFileDescriptor(uri, "r")?.use { it.detachFd() } ?: -7
        else context.withReadableCover(uri) { ParcelFileDescriptor.dup(it.fileDescriptor).detachFd() }
    } catch (_: SecurityException) { -9 } catch (_: CoverInputError) { -10 } catch (_: IOException) { -7 }
}
internal class Entry(
    val id: Long, val length: Long, val folder: Boolean, val sha: ByteArray,
    val path: String, val mapped: String,
)

internal class Vault : AutoCloseable {
    private val handle = AtomicLong(Bridge.begin().also { if (it <= 0) throw VaultFailure(6) })
    val id get() = handle.get()
    fun ensureOpen() { if (id == 0L) throw VaultFailure(5) }
    // Only a local save-as owns this gate. Never hold a UI lock over provider I/O.
    private val publication = java.util.concurrent.atomic.AtomicInteger(0)
    fun beginPublication() {
        if (!publication.compareAndSet(0, 1)) throw VaultFailure(5)
    }
    fun cancelBeforePublication(): Boolean {
        if (!publication.compareAndSet(0, 2)) return false
        close()
        return true
    }
    override fun close() {
        publication.compareAndSet(0, 2)
        val old = handle.getAndSet(0)
        if (old != 0L) Bridge.close(old)
    }

    fun create(target: ParcelFileDescriptor, sources: Sources, pass: ByteArray, progress: WorkProgress? = null): String {
        val key = ByteArray(128)
        try {
            val paths = sources.entries.map { it.path }.toTypedArray()
            val n = Bridge.create(id, target.fd, sources, paths, pass, key, progress).checked()
            ensureOpen()
            return String(key, 0, n, Charsets.US_ASCII)
        } finally { key.fill(0); pass.fill(0) }
    }

    fun unlock(pfd: ParcelFileDescriptor, pass: ByteArray, recovery: Boolean, grant: ReadGrant? = null): Int = try {
        Bridge.unlock(id, pfd.fd, pass, if (recovery) 1 else 0, grant).checked()
    } finally { pass.fill(0) }

    fun page(start: Int): List<Entry> {
        val out = ByteArray(128 * 1024)
        try {
            val n = Bridge.page(id, start, out).checked()
            val b = ByteBuffer.wrap(out, 0, n).order(ByteOrder.LITTLE_ENDIAN)
            fun text() = ByteArray(b.int).also { b.get(it) }.decodeToString()
            return buildList {
                while (b.hasRemaining()) {
                    add(Entry(b.long, b.long, b.get().toInt() == 1, ByteArray(32).also { b.get(it) }, text(), text()))
                }
            }
        } finally { out.fill(0) }
    }

    fun entries(total: Int): List<Entry> = buildList {
        while (size < total) addAll(page(size).ifEmpty { throw VaultFailure(2) })
    }

    fun verify(progress: WorkProgress? = null) { Bridge.verify(id, progress).checked() }
    fun checkAccess() { Bridge.checkAccess(id).checked() }

    fun read(item: Entry, position: Long, b: ByteArray, start: Int, len: Int): Int =
        Bridge.read(id, item.id, position, b, start, len).checked()

    fun write(item: Entry, output: OutputStream, written: (Int) -> Unit = {}) {
        ensureOpen()
        Bridge.read(id, item.id, 0, ByteArray(0), 0, 0).checked()
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = ByteArray(65536)
        var pos = 0L
        try {
            while (pos < item.length) {
                val n = read(item, pos, bytes, 0, bytes.size)
                if (n <= 0) throw VaultFailure(2)
                ensureOpen()
                output.write(bytes, 0, n)
                written(n)
                digest.update(bytes, 0, n)
                pos += n
            }
            if (!MessageDigest.isEqual(item.sha, digest.digest())) throw VaultFailure(2)
            ensureOpen()
        } finally { bytes.fill(0) }
    }
}
