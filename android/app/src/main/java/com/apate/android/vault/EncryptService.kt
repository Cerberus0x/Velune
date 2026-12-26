package com.apate.android.vault

import android.app.*
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import com.apate.android.R
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

// One local job, launched only from the visible encryption form. The Intent carries no data.
internal class EncryptionRequest(
    val files: List<Uri>, val folder: Uri?, val target: Uri, val pass: ByteArray, val vault: Vault
) {
    fun dispose() { pass.fill(0); vault.close() }
}

internal object Encryption {
    val work = MutableStateFlow<Work?>(null)
    private var request: EncryptionRequest? = null
    private var pending: ByteArray? = null
    private var expiry: Runnable? = null
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    var saved: Uri? = null
        private set
    private var fingerprint: ByteArray? = null
    private var deadline = 0L
    var owner: Any? = null
        private set

    fun submit(context: Context, input: EncryptionRequest, token: Any) {
        if (work.value != null) { input.dispose(); return }
        request = input
        owner = token
        work.value = Work(phase = 0)
        try {
            context.startForegroundService(Intent(context, EncryptService::class.java))
        } catch (_: Exception) { finish(input, null, null, null, 7) }
    }

    fun current() = request
    fun cancel() {
        if (request?.vault?.cancelBeforePublication() == true)
            work.update { it?.copy(stopping = true) }
    }

    fun finish(input: EncryptionRequest, key: ByteArray?, uri: Uri?, header: ByteArray?, error: Int) {
        input.dispose()
        if (request !== input) { key?.fill(0); return }
        request = null
        pending = key
        saved = uri
        fingerprint = header
        deadline = SystemClock.elapsedRealtime() + 600_000
        expiry = Runnable { clear() }.also { main.postDelayed(it, 600_000) }
        work.value = work.value?.copy(finished = true, error = error)
    }

    // A changed document at the same URI must never authorize revealing the original key.
    fun matches(header: ByteArray) = fingerprint?.contentEquals(header) == true
    fun take(): String? {
        val key = if (SystemClock.elapsedRealtime() < deadline) pending?.decodeToString() else null
        clear()
        return key
    }

    fun clear() {
        if (request != null) return
        expiry?.let { main.removeCallbacks(it) }
        expiry = null
        pending?.fill(0)
        pending = null
        fingerprint = null
        owner = null
        saved = null
        work.value = null
    }
}

class EncryptService : Service() {
    private val manager by lazy { getSystemService(NotificationManager::class.java) }
    private val channel = "velune.encryption"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var active: EncryptionRequest? = null
    private var lastUpdate = 0L
    private var lastPhase = -1

    override fun onBind(intent: Intent?) = null

    private fun notification(state: Work): Notification {
        val launch = Intent(this, VaultActivity::class.java).putExtra(VaultActivity.MODE, 1)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val builder = Notification.Builder(this, channel)
            .setSmallIcon(R.drawable.ic_work_lock)
            .setContentIntent(PendingIntent.getActivity(this, 71, launch, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setOnlyAlertOnce(true)
            .setOngoing(!state.finished).setAutoCancel(state.finished)
        if (state.finished) {
            builder.setContentTitle(when (state.error) {
                0 -> "文件已加密"
                5, 16 -> "已取消加密"
                else -> "加密未完成"
            }).setContentText(if (state.error == 0) "文件已保存" else "打开 Velune 查看")
        } else {
            builder.setContentTitle(state.title).setContentText(state.detail(this))
                .setProgress(100, state.percent ?: 0, state.percent == null)
        }
        return builder.build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (active != null) return START_NOT_STICKY
        val task = Encryption.current() ?: run { stopSelf(); return START_NOT_STICKY }
        active = task
        try {
            manager.createNotificationChannel(NotificationChannel(channel, "文件加密", NotificationManager.IMPORTANCE_LOW))
            manager.cancel(72)
            val alerts = manager.areNotificationsEnabled() &&
                manager.getNotificationChannel(channel)?.importance != NotificationManager.IMPORTANCE_NONE
            val state = requireNotNull(Encryption.work.value).copy(notify = alerts, background = true)
            startForeground(71, notification(state))
            Encryption.work.value = state
        } catch (_: Exception) {
            Encryption.finish(task, null, null, null, 7)
            active = null
            stopSelf()
            return START_NOT_STICKY
        }
        scope.launch {
            val io = Documents(contentResolver, task.vault, Cleanup(applicationContext))
            var key: ByteArray? = null
            var error = 0
            try {
                withContext(Dispatchers.IO) {
                    val sources = io.sources(task.files, task.folder, applicationContext)
                    key = io.create(task.target, sources, task.pass, WorkProgress { phase, done, total ->
                        Encryption.work.update { if (it == null || it.stopping) it else it.copy(phase = phase, done = done, total = total) }
                        val now = SystemClock.elapsedRealtime()
                        if (phase != lastPhase || now - lastUpdate >= 1000) {
                            lastPhase = phase
                            lastUpdate = now
                            val snapshot = Encryption.work.value
                            if (snapshot?.notify == true) runCatching { manager.notify(71, notification(snapshot)) }
                        }
                    }).second.toByteArray()
                }
            } catch (e: Exception) {
                error = (e as? VaultFailure)?.code ?: 7
                if (Encryption.work.value?.stopping == true && error != 18) error = 5
            } finally {
                Encryption.finish(task, key, io.createdFile, io.headerFingerprint, error)
                active = null
                stopForeground(STOP_FOREGROUND_REMOVE)
                Encryption.work.value?.let { result ->
                    runCatching { if (manager.areNotificationsEnabled()) manager.notify(72, notification(result)) }
                }
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        Encryption.cancel()
        stopSelf()
    }

    override fun onDestroy() {
        active?.vault?.cancelBeforePublication()
        scope.cancel()
        super.onDestroy()
    }
}
