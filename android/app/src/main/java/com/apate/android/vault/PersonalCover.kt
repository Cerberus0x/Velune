package com.apate.android.vault

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.graphics.pdf.PdfRenderer
import androidx.exifinterface.media.ExifInterface
import androidx.core.graphics.createBitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor as Descriptor
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.IOException

internal class CoverInputError(val hint: String, val canAdapt: Boolean = false) : IOException()

internal fun Descriptor.prefixBytes(length: Int, at: Long = 0): ByteArray {
    val bytes = ByteArray(length)
    if (statSize < at + length) return byteArrayOf()
    return if (Os.pread(fileDescriptor, bytes, 0, length, at) == length) bytes else byteArrayOf()
}

internal fun Descriptor.isJpeg() = prefixBytes(3).contentEquals(byteArrayOf(-1,-40,-1))

// A wrapped photo must never be silently flattened into a new public cover.
internal fun Descriptor.alreadyWrapped(): Boolean {
    val b = prefixBytes(6)
    if (b.size != 6) return false
    val offset = if (b[3].toInt() in -32..-31) {
        4L + (b[4].toInt() and 255) * 256 + (b[5].toInt() and 255)
    } else 2L
    return prefixBytes(12, offset).drop(4).toByteArray().contentEquals("APATEJ01".toByteArray())
}

private fun Descriptor.photoBitmap(edge: Int): Bitmap? {
    // Exif readers can advance the offset shared by dup(). Each pass starts
    // at byte zero, including when the provider reuses a descriptor.
    Os.lseek(fileDescriptor, 0, OsConstants.SEEK_SET)
    val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFileDescriptor(fileDescriptor, null, opts)
    if (opts.outWidth !in 1..65535 || opts.outHeight !in 1..65535) return null
    opts.inSampleSize = 1
    while (maxOf(opts.outWidth, opts.outHeight) > edge * opts.inSampleSize) opts.inSampleSize *= 2
    opts.inJustDecodeBounds = false
    Os.lseek(fileDescriptor, 0, OsConstants.SEEK_SET)
    val image = BitmapFactory.decodeFileDescriptor(fileDescriptor, null, opts) ?: return null
    if (!isJpeg()) return image
    val orientation = try {
        Os.lseek(fileDescriptor, 0, OsConstants.SEEK_SET)
        ExifInterface(fileDescriptor).getAttributeInt(ExifInterface.TAG_ORIENTATION, 1)
    } catch (_: IOException) { 1 }
    val transform = Matrix().apply {
        when (orientation) {
            2 -> setScale(-1f, 1f)
            3 -> setRotate(180f)
            4 -> setScale(1f, -1f)
            5 -> { setRotate(90f); postScale(-1f, 1f) }
            6 -> setRotate(90f)
            7 -> { setRotate(-90f); postScale(-1f, 1f) }
            8 -> setRotate(-90f)
        }
    }
    if (transform.isIdentity) return image
    return Bitmap.createBitmap(image, 0, 0, image.width, image.height, transform, true)
        .also { if (it !== image) image.recycle() }
}

internal data class CoverThumbnail(val label: String, val bitmap: Bitmap?, val pdf: Boolean)

internal fun Context.loadCoverThumbnail(uri: Uri): CoverThumbnail {
    val label = runCatching {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        }
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "自选封面"
    var pdf = false
    val image = try {
        withReadableCover(uri) { fd ->
            val head = fd.prefixBytes(8).toString(Charsets.ISO_8859_1)
            pdf = head.startsWith("%PDF-")
            when {
                pdf -> Descriptor.dup(fd.fileDescriptor).use { duplicate -> PdfRenderer(duplicate).use { renderer ->
                    renderer.openPage(0).use { page ->
                        val scale = 800f / maxOf(page.width, page.height).coerceAtLeast(1)
                        createBitmap((scale*page.width).toInt().coerceAtLeast(1),
                            (scale*page.height).toInt().coerceAtLeast(1), Bitmap.Config.ARGB_8888).apply {
                            eraseColor(android.graphics.Color.WHITE)
                            page.render(this, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        }
                    }
                } }
                (head.endsWith("ftyp") && !fd.isOtherPhoto()) || head.startsWith("\u001aE\u00df\u00a3") -> {
                    val media = MediaMetadataRetriever()
                    try {
                        media.setDataSource(fd.fileDescriptor)
                        val w = media.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: 0
                        val h = media.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: 0
                        if (Build.VERSION.SDK_INT >= 27) media.getScaledFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 960, 960)
                        else if (w > 0 && h > 0 && w.toLong()*h <= 4_194_304) media.frameAtTime else null
                    } finally { media.release() }
                }
                else -> fd.photoBitmap(960)
            }
        }
    } catch (_: Exception) { null }
    return CoverThumbnail(label, image, pdf)
}

// Only the displayed pixels of a non-standard JPEG are used for the new cover.
// On older Android versions unlink the private file before writing any bytes.
private fun Context.scratchCover(): Descriptor {
    if (Build.VERSION.SDK_INT >= 30) {
        val fd = Os.memfd_create("cover", 0)
        try { return Descriptor.dup(fd) } finally { Os.close(fd) }
    }
    val file = File.createTempFile("cover-", ".tmp", cacheDir)
    val result = Descriptor.open(file, Descriptor.MODE_READ_WRITE)
    if (!file.delete()) { result.close(); throw IOException() }
    return result
}

// A picker may return a pipe, even when a photo has a name and a size.
// Keep seekable files on their original descriptor. Bound temporary stream copies.
internal fun <T> Context.withReadableCover(uri: Uri, use: (Descriptor) -> T): T =
    (contentResolver.openFileDescriptor(uri, "r") ?: throw VaultFailure(10)).use { fd ->
        withSeekableInput(fd, use)
    }

internal fun <T> Context.withSeekableInput(fd: Descriptor, use: (Descriptor) -> T): T {
    if (fd.statSize >= 0 && OsConstants.S_ISREG(Os.fstat(fd.fileDescriptor).st_mode)) return use(fd)
    return scratchCover().use { copy ->
        Descriptor.AutoCloseInputStream(Descriptor.dup(fd.fileDescriptor)).use { input ->
            Descriptor.AutoCloseOutputStream(Descriptor.dup(copy.fileDescriptor)).use { output ->
                val buffer = ByteArray(65536)
                try {
                    var total = 0L
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        total += n
                        if (total > (64L shl 20)) throw CoverInputError("请先把文件保存到手机，再从文件夹里选择")
                        output.write(buffer, 0, n)
                    }
                } finally { buffer.fill(0) }
            }
        }
        Os.lseek(copy.fileDescriptor, 0, OsConstants.SEEK_SET)
        use(copy)
    }
}

internal fun Descriptor.isOtherPhoto(): Boolean {
    val head = prefixBytes(12).toString(Charsets.ISO_8859_1)
    return (head.startsWith("RIFF") && head.endsWith("WEBP")) ||
        (head.length == 12 && head.substring(4, 8) == "ftyp" &&
            head.takeLast(4) in setOf("heic", "heix", "mif1", "avif"))
}

internal fun <T> Context.withPlannedCover(
    vault: Vault, source: Descriptor, original: Descriptor, custom: Boolean, grant: ReadGrant?,
    use: (Descriptor, CoverPlan) -> T,
): T {
    val direct = try {
        vault.coverPlan(source, original, grant)
    } catch (e: CoverInputError) {
        if (!e.canAdapt || !custom || !(original.isJpeg() || original.isOtherPhoto()) || original.statSize !in 8L..(64L shl 20) ||
            source.statSize > (128L shl 20)) throw e
        if (original.alreadyWrapped()) throw CoverInputError("这张照片里已有加密文件，请换一张封面")
        null
    }
    if (direct != null) return use(original, direct)
    val length = original.statSize
    val hash = vault.fingerprint(original, length, grant)
    val image = original.photoBitmap(2560) ?: throw CoverInputError("这张照片打不开，请换一张封面")
    return scratchCover().use { copy ->
        try {
            Descriptor.AutoCloseOutputStream(Descriptor.dup(copy.fileDescriptor)).use { stream ->
                if (!image.compress(Bitmap.CompressFormat.JPEG, 94, stream)) throw IOException()
            }
        } finally { image.recycle() }
        if (hash != vault.fingerprint(original, length, grant)) throw VaultFailure(12)
        val plan = vault.coverPlan(source, copy, grant).copy(originalHash = hash)
        use(copy, plan)
    }
}
