package com.apate.android.vault

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.foundation.Image
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean

/** Neither a decoder nor the gallery gets a content URI or a plaintext file. */
internal class VideoSource(private val vault: Vault, private val item: Entry) : MediaDataSource() {
    private val closed = AtomicBoolean()
    override fun getSize() = item.length
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (closed.get()) throw VaultFailure(16)
        if (size == 0) return 0
        if (position >= item.length) return -1
        return vault.read(item, position, buffer, offset, size).let { if (it == 0) -1 else it }
    }
    override fun close() { closed.set(true) }
}

private class PhotoSource(val vault: Vault, val item: Entry) : InputStream() {
    var pos = 0L
    private val single = ByteArray(1)
    override fun read(): Int = if (read(single, 0, 1) < 0) -1 else single[0].toInt() and 255
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        val n = vault.read(item, pos, b, off, len)
        pos += n
        return if (n == 0) -1 else n
    }
    override fun skip(n: Long): Long = n.coerceIn(0, item.length - pos).also { pos += it }
}
internal fun photo(vault: Vault, item: Entry, edge: Int): Bitmap? {
    val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeStream(PhotoSource(vault, item), null, options)
    if (options.outWidth !in 1..65535 || options.outHeight !in 1..65535) return null
    while (maxOf(options.outWidth, options.outHeight) / options.inSampleSize.coerceAtLeast(1) > edge) {
        options.inSampleSize = options.inSampleSize.coerceAtLeast(1) * 2
    }
    options.inJustDecodeBounds = false
    return BitmapFactory.decodeStream(PhotoSource(vault, item), null, options)
}
internal val Entry.isVideo get() = path.substringAfterLast('.').lowercase() in setOf("mp4","webm","m4v","mkv","mov","3gp")
internal val Entry.isPhoto get() = path.substringAfterLast('.').lowercase() in setOf("jpeg","jpg","jpe","jfif","heif","webp","png","gif","bmp","heic","avif")

@Composable
internal fun Picture(vault: Vault, item: Entry, small: Boolean) {
    var scale by remember { mutableFloatStateOf(1f) }
    var shift by remember { mutableStateOf(Offset.Zero) }
    var done by remember { mutableStateOf(false) }
    var bitmap by remember { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(vault, item.id, small) {
        val result = withContext(Dispatchers.IO) {
            try { photo(vault, item, if (small) 112 else 3072) } catch (_: Exception) { null }
        }
        if (vault.id != 0L) { bitmap = result; done = true }
    }
    val image = bitmap
    if (image != null) {
        Image(image.asImageBitmap(), "照片", if (small) Modifier.size(54.dp) else Modifier
            .fillMaxWidth().height(340.dp).clipToBounds().pointerInput(Unit) {
                detectTransformGestures { _, pan, zoom, _ ->
                    scale = (scale * zoom).coerceIn(1f, 5f)
                    shift = if (scale == 1f) Offset.Zero else shift + pan
                }
            }.graphicsLayer { scaleX = scale; scaleY = scale; translationX = shift.x; translationY = shift.y })
    } else if (done && !small) PreviewUnavailable("照片")
    else if (!done) CircularProgressIndicator(Modifier.size(22.dp))
}

/** Released synchronously by the Activity on pause, even before recomposition. */
internal class Playback(private val vault: Vault, entry: Entry) : AutoCloseable {
    private val source = VideoSource(vault, entry)
    private var player: MediaPlayer? = null
    var duration by mutableIntStateOf(0)
    var failed by mutableStateOf(false)
    var playing by mutableStateOf(false)
    var aspect by mutableFloatStateOf(16f / 9)
    fun attach(holder: SurfaceHolder) {
        if (vault.id == 0L || player != null) return
        try {
            val p = MediaPlayer()
            player = p
            p.setDisplay(holder)
            p.setDataSource(source)
            p.setOnVideoSizeChangedListener { _, w, h -> if (h > 0 && w > 0) aspect = w.toFloat() / h }
            p.setOnErrorListener { _, _, _ -> failed = true; close(); true }
            p.setOnPreparedListener { if (player === it && vault.id != 0L) { duration = it.duration; toggle() } }
            p.setOnCompletionListener { playing = false }
            p.prepareAsync()
        } catch (_: Exception) { failed = true; close() }
    }
    fun toggle() {
        val p = player ?: return
        try {
            if (p.isPlaying) p.pause() else p.start()
            playing = p.isPlaying
        } catch (_: Exception) { failed = true; close() }
    }
    fun seek(position: Float) { runCatching { player?.seekTo(position.toLong(), MediaPlayer.SEEK_CLOSEST_SYNC) } }
    fun position() = runCatching { player?.currentPosition ?: 0 }.getOrDefault(0)
    override fun close() {
        val previous = player
        player = null
        source.close()
        previous?.release()
        duration = 0
        playing = false
    }
}

@Composable
internal fun Movie(playback: Playback) {
    DisposableEffect(playback) { onDispose { playback.close() } }
    var pos by remember { mutableFloatStateOf(0f) }
    var drag by remember { mutableStateOf(false) }
    LaunchedEffect(playback.playing) {
        while (playback.playing) {
            if (!drag) pos = playback.position().toFloat()
            delay(300)
        }
    }
    if (playback.failed) PreviewUnavailable("视频")
    else {
        BoxWithConstraints(Modifier.fillMaxWidth().clipToBounds(), contentAlignment = androidx.compose.ui.Alignment.Center) {
            val ratio = playback.aspect.coerceIn(.5f, 3f)
            val width = minOf(maxWidth, 380.dp * ratio)
            AndroidView(factory = { ctx ->
                SurfaceView(ctx).apply {
                    setSecure(true)
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) = playback.attach(holder)
                        override fun surfaceDestroyed(holder: SurfaceHolder) = playback.close()
                        override fun surfaceChanged(h: SurfaceHolder, format: Int, width: Int, height: Int) = Unit
                    })
                }
            }, modifier = Modifier.size(width, width / ratio))
        }
        if (playback.duration > 0) {
            Slider(pos, { drag = true; pos = it }, onValueChangeFinished = { playback.seek(pos); drag = false },
                valueRange = 0f..playback.duration.toFloat())
            TextButton(onClick = playback::toggle) {
                Text((if (playback.playing) "暂停" else "播放") + "   " + (pos.toInt()/1000) + " / " + (playback.duration/1000) + " 秒")
            }
        }
    }
}

@Composable
private fun PreviewUnavailable(kind: String) {
    var show by remember { mutableStateOf(true) }
    val hint = "导出原件后，可以用其他应用查看"
    if (show) FeedbackDialog("暂时无法预览$kind", hint) { show = false }
    else Text(hint)
}
