package com.apate.android.vault

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor as Descriptor
import android.system.Os
import java.security.MessageDigest
import java.io.File

// Stable order shared with outer.rs. Never infer type from a document name.
internal val coverTypes = listOf("mp4", "png", "jpg", "gif", "mov", "mkv", "pdf")
internal data class CoverPlan(val type: Int, val total: Long, val snapshot: Long, val cover: Long,
                              val sourceHash: List<Byte>, val coverHash: List<Byte>,
                              val originalHash: List<Byte>? = null) {
    val suffix get() = coverTypes[type]
    val attachment get() = suffix == "mkv" || suffix == "pdf"
}
internal fun interface SaveProgress { fun update(percent: Int) }

// Positional reads do not move the descriptor offset used by SAF or JNI.
// A length check cannot distinguish different covers of exactly the same size.
internal fun Vault.fingerprint(file: Descriptor, length: Long, grant: ReadGrant? = null): List<Byte> {
    val hash = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(65536)
    var offset = 0L
    while (offset < length) {
        ensureOpen()
        if (grant?.valid() == false) throw VaultFailure(9)
        val n = Os.pread(file.fileDescriptor, buffer, 0, minOf(length - offset, buffer.size.toLong()).toInt(), offset)
        if (n <= 0) throw VaultFailure(12)
        hash.update(buffer, 0, n)
        offset += n
    }
    if (file.statSize != length) throw VaultFailure(12)
    ensureOpen()
    if (grant?.valid() == false) throw VaultFailure(9)
    return hash.digest().toList()
}

internal fun Vault.coverPlan(source: Descriptor, cover: Descriptor, grant: ReadGrant? = null): CoverPlan {
    val sizes = LongArray(3)
    val code = Bridge.outer(id, source.fd, cover.fd, -1, 0, sizes, null, grant)
    if (code in listOf(-1, -2, -6, -17)) {
        if (sizes[0] != -1L) throw CoverInputError(
            if (code == -17 || code == -1) "请选择 .velune 或 .apate 加密文件"
            else "这份加密文件没能打开，请重新选择完整的加密文件"
        )
        if (code == -6 && source.statSize > (128L shl 20))
            throw CoverInputError("加密文件超过 128 MiB，请换用 MP4 或 MOV 封面")
        if (code == -6) throw CoverInputError("封面太大，请换一份小一点的文件", canAdapt = true)
        throw CoverInputError("这份文件暂时不能做封面，请换一个或用内置封面", canAdapt = true)
    }
    code.checked()
    if (code !in coverTypes.indices || sizes.any { it <= 0 }) throw VaultFailure(2)
    return CoverPlan(code, sizes[0], sizes[1], sizes[2],
        fingerprint(source, sizes[1], grant), fingerprint(cover, sizes[2], grant))
}

internal fun Vault.writeCover(source: Descriptor, cover: Descriptor, target: Descriptor,
                              plan: CoverPlan, grant: ReadGrant? = null, progress: SaveProgress): List<Byte> {
    val sizes = LongArray(3)
    val code = Bridge.outer(id, source.fd, cover.fd, target.fd, plan.total, sizes, progress, grant).checked()
    if (code != plan.type || !sizes.contentEquals(longArrayOf(plan.total, plan.snapshot, plan.cover))) {
        throw VaultFailure(12)
    }
    ensureOpen()
    if (fingerprint(source, plan.snapshot, grant) != plan.sourceHash ||
        fingerprint(cover, plan.cover, grant) != plan.coverHash) throw VaultFailure(12)
    return fingerprint(target, plan.total, grant)
}

// Only publicly shipped templates go through app cache. Original files and
// credentials stay on their descriptors. Open a fresh handle even for a template.
internal fun <T> Context.withCoverInputs(snapshot: Uri, custom: Uri?, template: String,
                                        use: (Descriptor, Descriptor) -> T): T {
    return withReadableCover(snapshot) { src ->
        if (custom != null) withReadableCover(custom) { use(src, it) } else {
            require(template in coverTypes)
            val file = File.createTempFile("cover-", ".tmp", cacheDir)
            try {
                assets.open("covers/moon.$template").use { input ->
                    file.outputStream().use { input.copyTo(it, 65536) }
                }
                Descriptor.open(file, Descriptor.MODE_READ_ONLY).use { use(src, it) }
            } finally { file.delete() }
        }
    }
}
