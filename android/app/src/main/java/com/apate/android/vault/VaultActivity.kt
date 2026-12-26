package com.apate.android.vault

import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import com.apate.android.R
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Process
import android.os.Bundle
import android.view.WindowManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ClipDescription
import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.clickable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.window.DialogProperties
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.foundation.BorderStroke
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Dp
import androidx.lifecycle.lifecycleScope
import com.apate.android.ui.theme.ApateColors
import com.apate.android.ui.theme.ApateTheme
import kotlinx.coroutines.*

/** No saved-state copy of credentials, paths, recovery keys or decrypted rows.
 * The system folder picker never keeps a live vault, file list or playback session. */
class VaultActivity : ComponentActivity() {
    companion object { const val MODE = "velune.mode" }
    private var justCreated: Uri? = null
    private val cleanup by lazy { Cleanup(applicationContext) }
    private var readGrant: ReadGrant? = null
    private var wrapping by mutableStateOf(false)
    private var template by mutableStateOf("jpg")
    private var custom by mutableStateOf<Uri?>(null)
    private var plan by mutableStateOf<CoverPlan?>(null)
    private var stage by mutableIntStateOf(-1)
    private var coverRevision by mutableIntStateOf(0)
    internal fun selectCover(uri: Uri) {
        custom = uri
        coverRevision++
        plan = null
        notice = ""
    }
    private val chooseCover = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        finishPick()
        if (it != null) selectCover(it)
    }
    private var plainSelection by mutableStateOf<Uri?>(null)
    internal fun selectInput(uri: Uri) {
        plan = null
        if (!wrapping) {
            if (!creating) destination = null
            files = listOf(uri)
            folder = null
            return
        }
        val turn = generation
        lifecycleScope.launch {
            val kind = withContext(Dispatchers.IO) {
                runCatching {
                    withReadableCover(uri) {
                        when {
                            it.isOtherPhoto() -> "photo"
                            it.isJpeg() -> if (it.alreadyWrapped()) "wrapped" else "photo"
                            it.prefixBytes(8).contentEquals("APATEV2\u0000".toByteArray()) -> "archive"
                            else -> "other"
                        }
                    }
                }.getOrNull()
            }
            if (turn != generation) return@launch
            when (kind) {
                "photo" -> plainSelection = uri
                "wrapped" -> notice = "这张照片已有封面，请从首页的「打开文件」查看"
                "archive" -> { files = listOf(uri); folder = null; notice = "" }
                "other" -> notice = "请选择 .velune 或 .apate 加密文件"
                else -> notice = "请把文件保存到手机后再选一次"
            }
        }
    }
    private var creating by mutableStateOf(false)
    private var files by mutableStateOf(emptyList<Uri>())
    private var folder by mutableStateOf<Uri?>(null)
    private var destination by mutableStateOf<Uri?>(null)
    private var secret by mutableStateOf("")
    private var confirm by mutableStateOf("")
    private var recovery by mutableStateOf(false)
    private var resultKey by mutableStateOf("")
    private var notice by mutableStateOf("")
    private var session by mutableStateOf<Vault?>(null)
    private var busy by mutableStateOf(false)
    private var entries by mutableStateOf(emptyList<Entry>())
    private var preview by mutableStateOf<Entry?>(null)
    private var playback: Playback? = null
    private var generation by mutableIntStateOf(0)
    private var exporting by mutableStateOf<List<Entry>?>(null)
    private val open = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        finishPick()
        if (it != null) selectInput(it)
    }
    private val inputs = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
        finishPick()
        if (it.isNotEmpty()) { files = it; folder = null }
    }
    private val inputTree = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) {
        finishPick()
        if (it != null) { folder = it; files = emptyList() }
    }
    private val outputTree = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) {
        finishPick()
        if (it != null) {
            destination = it.takeIf { uri -> uri.authority == "com.android.externalstorage.documents" }
            notice = if (destination == null) "请选择手机里的文件夹" else ""
        }
    }

    // One in-memory draft for the system picker, never a live unlocked session.
    private var pickerConfirm: ByteArray? = null
    private var pickerPlan: CoverPlan? = null
    private fun pick(launch: () -> Unit) {
        if (pickerPending || busy) return
        pickerPending = true
        pickerSecret = secret.toByteArray()
        pickerConfirm = confirm.toByteArray()
        pickerPlan = plan
        pickerDeadline = SystemClock.elapsedRealtime() + 60_000
        pickerTimeout = lifecycleScope.launch { delay(60_000); discardPicker() }
        try { launch() } catch (_: Exception) {
            finishPick()
            notice = "没能打开选择窗口，请再试一次"
        }
    }
    private fun finishPick(): Boolean {
        val valid = pickerPending && SystemClock.elapsedRealtime() < pickerDeadline &&
            !getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked
        if (valid) {
            secret = pickerSecret?.decodeToString().orEmpty()
            confirm = pickerConfirm?.decodeToString().orEmpty()
            plan = pickerPlan
        }
        discardPicker()
        return valid
    }
    private var pickerSecret: ByteArray? = null
    private var pickerDeadline = 0L
    private var pickerTimeout: Job? = null
    private var chooseAfterPreview by mutableStateOf(false)
    private var pickerPending = false
    private fun discardPicker() {
        pickerTimeout?.cancel()
        pickerTimeout = null
        pickerConfirm?.fill(0)
        pickerConfirm = null
        pickerPlan = null
        pickerSecret?.fill(0)
        pickerSecret = null
        pickerDeadline = 0
        pickerPending = false
    }
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            discardPicker()
            foregroundToken = Any()
            lock()
        }
    }
    private val saveTree = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { folder ->
        val restored = finishPick()
        if (folder == null || folder.authority != "com.android.externalstorage.documents" ||
            files.size != 1 || creating || wrapping || session != null) {
            if (folder != null) notice = "请选择手机里的文件夹"
            return@registerForActivityResult
        }
        destination = folder
        if (restored && secret.isNotEmpty()) start()
        else notice = "已选好保存位置，再解锁一次就能导出"
    }
    private fun chooseSaveFolder(fromPreview: Boolean) {
        if (pickerPending || busy || files.size != 1 || (!fromPreview && secret.isEmpty())) return
        if (fromPreview) lock()
        destination = null
        pick { saveTree.launch(null) }
    }

    private var resumed by mutableStateOf(false)
    private var foregroundToken = Any()
    private var localWork by mutableStateOf(Work(9))
    private var awaitingKey = false
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (finishPick() && creating && secret.isNotEmpty()) start()
    }
    override fun onResume() {
        super.onResume()
        resumed = true
    }

    private fun revealKey() {
        awaitingKey = false
        justCreated = Encryption.saved
        resultKey = Encryption.take().orEmpty()
        if (resultKey.isEmpty()) notice = "文件已保存，使用密码即可打开"
    }

    private fun authenticateResult() {
        val saved = Encryption.saved ?: return
        val expected = Encryption.work.value ?: return
        val pass = secret.toByteArray()
        secret = ""
        val current = generation
        busy = true
        localWork = Work(9)
        lifecycleScope.launch {
            try {
                val header = withContext(Dispatchers.IO) {
                    Vault().use { v ->
                        applicationContext.withReadableCover(saved) { fd ->
                            val digest = fd.headerDigest()
                            v.unlock(fd, pass, false)
                            digest
                        }
                    }
                }
                if (current == generation && resumed && Encryption.work.value === expected) {
                    if (Encryption.matches(header)) revealKey() else notice = "文件有变化，请用原件打开"
                }
            } catch (e: Exception) {
                if (current == generation) notice = problem(e)
            } finally {
                pass.fill(0)
                if (current == generation) busy = false
            }
        }
    }

    private fun copyKey() {
        if (resultKey.isEmpty()) return
        val clip = ClipData.newPlainText("Velune", resultKey)
        val sensitive = if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
            else "android.content.extra.IS_SENSITIVE"
        clip.description.extras = PersistableBundle().apply { putBoolean(sensitive, true) }
        notice = try {
            getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
            "已复制恢复密钥，请单独保管"
        } catch (_: Exception) { "请长按恢复密钥复制" }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        if (!Bridge.available) {
            setContent { ApateTheme {
                AlertDialog(onDismissRequest = { finish() }, title = { Text("这台设备暂时打不开") },
                    text = { Text("请在电脑上用 Velune 离线版打开文件") },
                    confirmButton = { TextButton({ finish() }) { Text("知道了") } })
            } }
            return
        }
        val requested = intent.getIntExtra(MODE, 0)
        chooseMode(if (requested == 1 || requested == 2) requested else 0)
        cleanup.restore()
        setContent {
            ApateTheme {
                Surface(color = ApateColors.Background, contentColor = ApateColors.TextPrimary, modifier = Modifier.fillMaxSize()) { Screen() }
            }
        }
    }
    override fun onDestroy() {
        unregisterReceiver(screenOff)
        discardPicker()
        super.onDestroy()
    }
    override fun onPause() {
        resumed = false
        foregroundToken = Any()
        lock()
        super.onPause()
    }

    private fun hidePreview() {
        playback?.close()
        playback = null
        preview = null
    }
    private fun cancelOrLock() {
        if (wrapping && busy && session?.cancelBeforePublication() == false) {
            stage = 103
            return
        }
        lock()
    }
    private fun lock() {
        generation++
        plainSelection = null
        chooseAfterPreview = false
        stage = -1
        plan = null
        session?.close()
        session = null
        readGrant = null
        hidePreview()
        busy = false
        entries = emptyList()
        exporting = null
        justCreated = null
        resultKey = ""
        secret = ""
        confirm = ""
        notice = ""
    }
    private fun problem(e: Exception): String = (e as? CoverInputError)?.hint ?: when ((e as? VaultFailure)?.code) {
        1 -> if (wrapping) "换个文件，或试试内置模板" else "请选择完整的加密文件，旧版文件可在首页还原"
        2 -> "请换用原件或另一份完整的加密文件"
        3 -> if (recovery) "请检查恢复密钥，确认它和文件匹配" else "请检查密码，再试一次"
        13 -> "没找到加密内容，请换用原件或标准加密文件"
        5, 16 -> "已锁定"
        6 -> "文件太大或空间不足，请换个文件或腾出空间"
        9 -> "请重新选择文件"
        10 -> "请先把完整的文件保存到手机上"
        12 -> "原件有变化，请重新选择"
        14, 15 -> "请换个文件名或保存位置，避开原件"
        17 -> "请检查密码或恢复密钥"
        18 -> "请检查保存位置，清理未完成的 .partial 文件"
        else -> "请检查可用空间，再选一次文件和保存位置"
    }
    private fun chooseMode(mode: Int) {
        discardPicker()
        lock()
        creating = mode == 1
        wrapping = mode == 2
        if (mode == 0) destination = null
        recovery = false
        files = emptyList()
        folder = null
        custom = null
    }
    private fun outer(checkOnly: Boolean) {
        val input = files.singleOrNull() ?: return
        val tree = destination ?: return
        val selectedCover = custom
        val chosen = template
        val requested = plan
        if (busy || !wrapping || !checkOnly && (requested == null || secret.isEmpty())) return
        val useKey = recovery
        val draft = if (checkOnly) secret.toByteArray() else null
        val pass = if (checkOnly) byteArrayOf() else secret.toByteArray()
        lock()
        val current = generation
        val v = Vault()
        session = v
        busy = true
        localWork = Work(6)
        val app = applicationContext
        val grant = ReadGrant {
            app.checkUriPermission(tree, Process.myPid(), Process.myUid(),
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION) == PackageManager.PERMISSION_GRANTED &&
            listOfNotNull(input, selectedCover).all {
                app.checkUriPermission(it, Process.myPid(), Process.myUid(),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION) == PackageManager.PERMISSION_GRANTED
            }
        }
        readGrant = grant
        lifecycleScope.launch {
            try {
                val (examined, label) = withContext(Dispatchers.IO) {
                    app.withCoverInputs(input, selectedCover, chosen) { src, cover ->
                        app.withPlannedCover(v, src, cover, selectedCover != null, grant) { prepared, now ->
                            if (checkOnly) now to null else {
                                if (now != requested) throw VaultFailure(12)
                                val saved = Documents(contentResolver, v, cleanup).saveCover(
                                    tree, src, prepared, now, pass, useKey, grant,
                                ) { value ->
                                    runOnUiThread { if (generation == current && busy && value > stage) stage = value }
                                }
                                now to saved
                            }
                        }
                    }
                }
                if (generation == current) {
                    if (label == null) plan = examined
                    else notice = "已保存 $label"
                }
            } catch (e: Exception) {
                if (generation == current) {
                    if ((e as? VaultFailure)?.code == 3) plan = requested
                    notice = problem(e)
                }
            } finally {
                if (draft != null) {
                    if (generation == current) secret = draft.decodeToString()
                    draft.fill(0)
                }
                pass.fill(0)
                v.close()
                if (generation == current) { session = null; readGrant = null; busy = false; stage = -1 }
            }
        }
    }

    private fun start() {
        if (busy || secret.isEmpty()) return
        if (creating && (confirm != secret || secret.length < 8)) {
            notice = "密码至少 8 个字符，两次输入要一致"
            return
        }
        if (creating && Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !getSharedPreferences("velune-options", MODE_PRIVATE).getBoolean("asked-for-notifications", false)) {
            getSharedPreferences("velune-options", MODE_PRIVATE).edit { putBoolean("asked-for-notifications", true) }
            pick { permission.launch(android.Manifest.permission.POST_NOTIFICATIONS) }
            return
        }
        val pass = secret.toByteArray()
        val make = creating
        val selected = files
        val directory = folder
        val target = destination
        val useKey = recovery
        lock()
        val current = generation
        val v = try { Vault() } catch (e: Exception) {
            pass.fill(0)
            notice = problem(e)
            return
        }
        val app = applicationContext
        if (make) {
            Encryption.submit(app, EncryptionRequest(selected, directory, requireNotNull(target), pass, v), foregroundToken)
            return
        }
        localWork = Work(9)
        val grant = ReadGrant {
            app.checkUriPermission(selected.single(), Process.myPid(), Process.myUid(),
                Intent.FLAG_GRANT_READ_URI_PERMISSION) == PackageManager.PERMISSION_GRANTED
        }
        readGrant = grant
        session = v
        busy = true
        lifecycleScope.launch {
            try {
                val rows = withContext(Dispatchers.IO) {
                    val count = app.withReadableCover(selected.single()) {
                        v.unlock(it, pass, useKey, grant)
                    }
                    v.entries(count)
                }
                if (current == generation) entries = rows
            } catch (e: Exception) {
                if (current == generation) { lock(); notice = problem(e) }
            } finally {
                pass.fill(0)
                if (current == generation) busy = false
            }
        }
    }

    private fun runAction(items: List<Entry>) {
        val v = session ?: return
        if (busy || destination == null) return
        val current = generation
        val target = destination
        hidePreview()
        exporting = null
        localWork = Work(8)
        busy = true
        lifecycleScope.launch {
            try {
                val message = withContext(Dispatchers.IO) {
                    val label = Documents(contentResolver, v, cleanup).export(requireNotNull(target), items) { phase, done, total ->
                        runOnUiThread {
                            if (current == generation && busy) localWork = localWork.copy(
                                phase = if (phase == 3) 8 else phase, done = done, total = total)
                        }
                    }
                    "已导出到 $label"
                }
                if (current == generation) notice = message
            } catch (e: Exception) {
                if (current == generation) notice = problem(e)
            } finally { if (current == generation) busy = false }
        }
    }

    @Composable
    private fun Screen() {
        val task by Encryption.work.collectAsState()
        val encryption = task.takeIf { creating }
        LaunchedEffect(encryption?.finished, resumed) {
            if (encryption == null && awaitingKey) {
                awaitingKey = false
                if (resultKey.isEmpty()) {
                    lock()
                    notice = "文件已保存，使用密码即可打开"
                }
            }
            if (resumed && encryption?.finished == true && encryption === Encryption.work.value) {
                if (encryption.error != 0) {
                    notice = if (encryption.error in listOf(5, 16)) "已取消加密，原文件已保留"
                        else problem(VaultFailure(encryption.error))
                    Encryption.clear()
                } else if (Encryption.owner === foregroundToken &&
                    !getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) revealKey()
                else awaitingKey = true
            }
        }
        val vault = session
        val generationAtStart = generation
        val grant = readGrant
        LaunchedEffect(vault, grant) {
            if (vault != null && grant != null) {
                while (true) {
                    delay(500)
                    if (!withContext(Dispatchers.IO) { runCatching { grant.valid() }.getOrDefault(false) }) {
                        if (generation == generationAtStart) {
                            if (wrapping && busy && vault.cancelBeforePublication() == false) {
                                stage = 103
                                break
                            }
                            lock()
                            notice = problem(VaultFailure(9))
                        }
                        break
                    }
                }
            }
        }
        val item = preview
        val active = vault != null || resultKey.isNotEmpty()
        BackHandler(active) { if (item != null) hidePreview() else cancelOrLock() }
        Column(Modifier.fillMaxSize().background(Brush.verticalGradient(listOf(Color(0xff0b1e46), ApateColors.DeepBackground)))
            .safeDrawingPadding().imePadding().padding(horizontal = 20.dp)) {
            if (encryption != null && !encryption.finished) {
                BackHandler { if (encryption.background) moveTaskToBack(true) }
                WorkScreen(encryption, Encryption::cancel) { moveTaskToBack(true) }
                return@Column
            }
            if (busy) {
                val display = when {
                    stage == 103 -> localWork.copy(phase = 4)
                    stage >= 100 -> localWork.copy(phase = 8)
                    stage >= 0 -> localWork.copy(phase = 7, done = stage.toLong(), total = 100)
                    else -> localWork
                }
                BackHandler { if (stage != 103) cancelOrLock() }
                WorkScreen(display, ::cancelOrLock)
                return@Column
            }
            if (encryption?.finished == true && encryption.error == 0 && resultKey.isEmpty()) {
                BackHandler { Encryption.clear(); finish() }
                Column(Modifier.verticalScroll(rememberScrollState()).padding(vertical = 32.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text("文件已加密", fontSize = 28.sp)
                    Text("用密码就能打开文件。想单独保管恢复密钥，请在加密完成后 10 分钟内输入密码", color = ApateColors.TextSecondary)
                    Password("密码", secret) { secret = it }
                    Button(::authenticateResult, Modifier.fillMaxWidth().heightIn(min = 54.dp), enabled = secret.isNotEmpty()) { Text("查看恢复密钥") }
                    OutlinedButton({ Encryption.clear(); finish() }, Modifier.fillMaxWidth().heightIn(min = 50.dp)) { Text("完成并返回首页") }
                }
                if (notice.isNotBlank()) FeedbackDialog("请检查一下", notice, "知道了") { notice = "" }
                return@Column
            }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(when {
                    resultKey.isNotEmpty() -> "文件已加密"
                    item != null -> "预览"
                    vault != null && !creating && !wrapping -> if (destination == null) "仅预览" else "预览与导出"
                    creating -> "加密文件"
                    wrapping -> "伪装外观"
                    else -> "打开文件"
                }, fontSize = 26.sp, lineHeight = 34.sp, modifier = Modifier.weight(1f).semantics { heading() })
                TextButton(onClick = { lock(); finish() }) {
                    Text(if (active) "安全退出" else "返回", color = ApateColors.TextAccent)
                }
            }
            val pending by Cleanup.warning.collectAsState()
            if (pending && notice.isBlank() && exporting == null && plainSelection == null && !chooseAfterPreview) {
                FeedbackDialog("请检查上次的保存位置", "未完成的 .partial 文件里可能有未加密的内容，请确认后再清理", "已检查") { cleanup.acknowledge() }
            } else if (notice.isNotBlank()) {
                val title = when {
                    notice.startsWith("已取消") -> "已停止"
                    notice.startsWith("已复制") -> "复制成功"
                    notice.startsWith("已保存") -> "保存成功"
                    notice.startsWith("已导出") -> "导出完成"
                    notice.startsWith("已选好") -> "继续打开"
                    notice.startsWith("请检查密码") || notice.startsWith("请检查恢复密钥") -> "没能打开文件"
                    else -> "请检查一下"
                }
                FeedbackDialog(title, notice, "知道了") { notice = "" }
            }
            // Animate only incoming content. Never retain a private frame for an exit animation.
            val page = when {
                resultKey.isNotEmpty() -> 1
                item != null -> 2
                vault != null -> 3
                wrapping -> 4
                creating -> 5
                else -> 6
            }
            val reveal = remember(page) { Animatable(0f) }
            LaunchedEffect(reveal) { reveal.animateTo(1f, tween(235)) }
            Column(Modifier.weight(1f).fillMaxWidth().graphicsLayer {
                alpha = reveal.value
                translationY = 12.dp.toPx() * (1f - reveal.value)
            }) {
                when {
                    resultKey.isNotEmpty() -> {
                        Column(Modifier.verticalScroll(rememberScrollState()).padding(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                            Text("记下恢复密钥", style = MaterialTheme.typography.titleMedium)
                            Text("忘记密码时，用它也能打开文件。请单独保管，离开后就看不到了", color = ApateColors.TextSecondary)
                            SelectionContainer { Text(resultKey, modifier = Modifier.fillMaxWidth().background(ApateColors.Control, RoundedCornerShape(18.dp)).padding(18.dp),
                                fontFamily = FontFamily.Monospace, lineHeight = 26.sp, fontSize = 16.sp, color = Color(0xffc9ddff)) }
                            OutlinedButton(onClick = ::copyKey, Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
                                Icon(Icons.Outlined.ContentCopy, null, Modifier.size(19.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("复制恢复密钥")
                            }
                            Text(".velune 文件已保存。你还可以给它加上封面，另存一份", color = ApateColors.TextSecondary)
                            Button(onClick = {
                                val uri = justCreated
                                val picked = custom
                                chooseMode(2)
                                custom = picked
                                if (uri != null) files = listOf(uri)
                            }, Modifier.fillMaxWidth().heightIn(min = 54.dp)) { Text("已记下，去伪装外观") }
                            OutlinedButton(onClick = { lock(); finish() }, Modifier.fillMaxWidth().heightIn(min = 50.dp)) { Text("完成并返回首页") }
                        }
                    }
                    vault == null -> Locked()
                    item != null -> LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        item { Text(item.path); TextButton(onClick = ::hidePreview) { Text("返回文件列表") } }
                        item {
                            Box(Modifier.fillMaxWidth().clipToBounds()) {
                                Column {
                                    if (item.isPhoto) Picture(vault, item, false)
                                    else playback?.let { Movie(it) }
                                }
                            }
                        }
                        item {
                            if (destination != null) Button({ exporting = listOf(item) }, Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("导出原件") }
                            else TextButton({ chooseAfterPreview = true }) { Text("转到保存模式") }
                        }
                    }
                    else -> Gallery(vault)
                }
            }
        }
        if (chooseAfterPreview) AlertDialog(
            onDismissRequest = { chooseAfterPreview = false },
            title = { Text("选择保存位置") },
            text = { Text("离开预览后会自动锁定。选好文件夹，再解锁一次就能导出") },
            confirmButton = { TextButton({ chooseSaveFolder(true) }) { Text("选择文件夹") } },
            dismissButton = { TextButton({ chooseAfterPreview = false }) { Text("继续预览") } },
        )
        plainSelection?.let { photo ->
            AlertDialog(
                onDismissRequest = { plainSelection = null },
                title = { Text("这张照片用来做什么？") },
                text = { Text("做封面时，所有人都能看到它。想把照片藏在里面，先加密这张照片") },
                confirmButton = { TextButton({
                    plainSelection = null
                    selectCover(photo)
                }) { Text("用作封面") } },
                dismissButton = { TextButton({
                    chooseMode(1)
                    files = listOf(photo)
                }) { Text("加密照片") } },
            )
        }
        exporting?.let { selection ->
            AlertDialog(onDismissRequest = { exporting = null }, title = { Text("导出未加密的内容？") },
                text = {
                    val mapped = selection.filter { it.path != it.mapped }
                    LazyColumn {
                        item { Text("将把 ${selection.size} 项原件存入新文件夹。网盘可能会自动同步，请留在这里等导出完成") }
                        items(mapped) { Text(it.path + " → " + it.mapped) }
                    }
                },
                dismissButton = { TextButton({ exporting = null }) { Text("取消") } },
                confirmButton = { Button({ runAction(selection) }) { Text("确认导出") } })
        }
    }

    @Composable
    private fun Locked() {
        val ready = files.isNotEmpty() || folder != null
        val page = androidx.compose.foundation.lazy.rememberLazyListState()
        LaunchedEffect(plan, coverRevision) {
            if (plan != null) page.animateScrollToItem(3)
            else if (wrapping && custom != null) page.scrollToItem(0)
        }
        LazyColumn(state = page, verticalArrangement = Arrangement.spacedBy(16.dp), contentPadding = PaddingValues(vertical = 12.dp)) {
            if (wrapping) {
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        val selectedUri = custom
                        if (selectedUri == null) {
                            Text("内置封面 · ${template.uppercase()}", style = MaterialTheme.typography.titleMedium)
                            val image = when (template) {
                                "jpg" -> R.drawable.cover_jpg
                                "png" -> R.drawable.cover_png
                                "gif" -> R.drawable.cover_gif
                                "mp4" -> R.drawable.cover_mp4
                                "mov" -> R.drawable.cover_mp4
                                "mkv" -> R.drawable.cover_mkv
                                else -> R.drawable.cover_pdf
                            }
                            Image(painterResource(image), "封面预览", Modifier.fillMaxWidth().aspectRatio(if (template == "pdf") 1.54f else 2.1f)
                                .clip(RoundedCornerShape(19.dp)), contentScale = ContentScale.Crop)
                        } else key(selectedUri, coverRevision) {
                            val details by produceState<CoverThumbnail?>(null) {
                                value = withContext(Dispatchers.IO) { applicationContext.loadCoverThumbnail(selectedUri) }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("已选封面", style = MaterialTheme.typography.titleMedium, color = Color(0xffbdd6ff))
                                Spacer(Modifier.width(12.dp))
                                details?.let { thumb ->
                                    Text(thumb.label, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                        color = ApateColors.TextSecondary, modifier = Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite })
                                }
                            }
                            val thumb = details
                            if (thumb == null) {
                                LinearProgressIndicator(Modifier.fillMaxWidth())
                            } else {
                                thumb.bitmap?.let { bitmap ->
                                    BoxWithConstraints(Modifier.fillMaxWidth()) {
                                        val height = (maxWidth * (bitmap.height.toFloat() / bitmap.width)).coerceIn(112.dp, 236.dp)
                                        Box(Modifier.fillMaxWidth().height(height).clip(RoundedCornerShape(12.dp))
                                            .background(ApateColors.DeepBackground)) {
                                            Image(bitmap.asImageBitmap(), "自选封面预览", Modifier.matchParentSize(), contentScale = ContentScale.Fit)
                                        }
                                    }
                                }
                                if (thumb.bitmap == null) Text("暂时看不到预览，可以继续检查封面", color = ApateColors.TextSecondary)
                                if (thumb.pdf) Text("PDF 请用内置模板或相同版式的文件", color = ApateColors.TextSecondary)
                            }
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            OutlinedButton({ pick { chooseCover.launch(arrayOf("*/*")) } }, Modifier.weight(1f).heightIn(min = 50.dp)) {
                                Text(if (selectedUri == null) "选择自己的封面" else "更换封面", color = Color(0xffd1e1ff))
                            }
                            if (selectedUri != null) {
                                TextButton({
                                    custom = null; plan = null; notice = ""
                                }, Modifier.weight(1f).heightIn(min = 50.dp)) {
                                    Text("换用内置封面", color = ApateColors.TextAccent)
                                }
                            }
                        }
                        if (selectedUri == null) listOf("jpg","png","gif","mp4","mov","mkv","pdf").chunked(4).forEach { group ->
                            Row(Modifier.fillMaxWidth(),horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                group.forEach { type ->
                                    val selected = custom == null && template == type
                                    Surface(selected = selected, onClick = {
                                        custom = null; template = type; plan = null; notice = ""
                                    }, modifier = Modifier.weight(1f).heightIn(min = 46.dp), shape = RoundedCornerShape(14.dp),
                                        contentColor = Color.White, color = if (selected) Color(0xff204da4) else Color(0xff102045)) {
                                        Box(contentAlignment = Alignment.Center) { Text(type.uppercase(), fontSize = 14.sp) }
                                    }
                                }
                                if (group.size < 4) Spacer(Modifier.weight(1f))
                            }
                        }
                        Text("所有人都能看到封面，请避开私人内容", color = ApateColors.TextSecondary)
                        if (template == "pdf" && custom == null) Text("PDF 请用内置模板或相同版式的文件", color = ApateColors.TextSecondary)
                    }
                }
            }
            item {
                Text(when {
                    wrapping -> if (ready) "要放进封面的文件" else "已有的 .apate 文件也可以直接选"
                    creating -> "选好文件，设置一个只有你知道的密码"
                    else -> "选择 .velune、.apate 或伪装文件"
                }, color = ApateColors.TextSecondary)
            }
            item {
                Column(if (!creating) Modifier.fillMaxWidth() else Modifier.fillMaxWidth()
                    .background(ApateColors.Panel, RoundedCornerShape(22.dp)).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    val selectedNames = files
                    if (selectedNames.isNotEmpty()) {
                        val first = selectedNames.first()
                        val name by produceState<String?>(null, first) {
                            value = withContext(Dispatchers.IO) { runCatching {
                                contentResolver.query(first, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
                                    ?.use { if (it.moveToFirst()) it.getString(0) else null }
                            }.getOrNull() }
                        }
                        name?.let { Text(it, maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis, color = ApateColors.TextAccent) }
                    }
                    if (wrapping && !ready) {
                        OutlinedButton({ pick { open.launch(arrayOf("*/*")) } }, Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
                            Text("选择已加密的 .velune 文件", color = ApateColors.TextAccent)
                        }
                        Button({
                            val picked = custom
                            chooseMode(1)
                            custom = picked
                            pick { inputs.launch(arrayOf("*/*")) }
                        }, Modifier.fillMaxWidth().heightIn(min = 56.dp)) { Text("还没加密？先选文件") }
                    } else Button({
                        pick { if (creating) inputs.launch(arrayOf("*/*")) else open.launch(arrayOf("*/*")) }
                    }, Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
                        Text(if (files.isNotEmpty()) "已选 ${files.size} 个文件 · 重选" else "选择文件")
                    }
                    if (creating) OutlinedButton({ pick { inputTree.launch(null) } }, Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text(if (folder != null) "已选文件夹 · 重选" else "选择文件夹")
                    }
                    if (creating) HorizontalDivider(color = ApateColors.BorderSubtle)
                    if (creating || (wrapping && ready)) Button({ pick { outputTree.launch(null) } }, Modifier.fillMaxWidth().heightIn(min = 54.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xff245ce0), contentColor = Color.White)) {
                        Text(if (destination != null) "已选保存位置 · 更换" else "选择保存位置")
                    }

                }
            }
            if (wrapping) {
                val previewPlan = plan
                if (previewPlan == null) {
                    if (ready && destination != null) item { Button({ outer(true) }, Modifier.fillMaxWidth().heightIn(min = 54.dp)) {
                        Text("继续设置")
                    } }
                } else item {
                    val size = android.text.format.Formatter.formatFileSize(this@VaultActivity, previewPlan.total)
                    val needed = android.text.format.Formatter.formatFileSize(this@VaultActivity, previewPlan.total + (16L shl 20))
                    Text("${previewPlan.suffix.uppercase()} · $size", style = MaterialTheme.typography.titleMedium)
                    if (previewPlan.originalHash != null)
                        Text("只用静态画面做 JPG 封面，原图会保留", color = ApateColors.TextAccent)
                    Text("请留出 $needed 空间")
                    Text("文件的大小、格式和时间也会公开显示", color = ApateColors.TextSecondary)

                    if (previewPlan.attachment) Text("加密附件可以单独取出，打开仍需密码或恢复密钥")
                }
            }
            if (!wrapping || plan != null) item {
                if (!creating) Row(Modifier.fillMaxWidth().heightIn(min=48.dp).toggleable(value = recovery, role = Role.Checkbox) { recovery = it; secret = "" }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(recovery, null)
                    Spacer(Modifier.width(10.dp))
                    Text("使用恢复密钥")
                }
                Password(if (recovery) "恢复密钥" else if (creating) "设置密码，至少 8 个字符" else "密码", secret) { secret = it }
                if (creating) {
                    Spacer(Modifier.height(8.dp))
                    Password("确认密码", confirm) { confirm = it }
                }
            }
            if (!creating && !wrapping) item {
                val enabled = ready && secret.isNotEmpty()
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button({ destination = null; start() }, Modifier.fillMaxWidth().heightIn(min = 54.dp),
                        colors = ButtonDefaults.buttonColors(disabledContentColor = Color(0xff96a5be)),
                        enabled = enabled) {
                        Icon(Icons.Outlined.Visibility, null, Modifier.size(21.dp))
                        Spacer(Modifier.width(10.dp))
                        Text("仅预览")
                    }
                    OutlinedButton({
                        if (destination == null) chooseSaveFolder(false) else start()
                    }, Modifier.fillMaxWidth().heightIn(min = 54.dp),
                        border = BorderStroke(1.dp, if (enabled) ApateColors.BorderAccent else ApateColors.BorderSubtle),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xffc5daff), disabledContentColor = Color(0xff96a5be)),
                        enabled = enabled) {
                        Icon(Icons.Outlined.FolderOpen, null, Modifier.size(21.dp))
                        Spacer(Modifier.width(10.dp))
                        Text("打开并保存")
                    }
                    if (destination != null) TextButton({ chooseSaveFolder(false) }, enabled = enabled) { Text("更换保存位置") }
                    Text(if (destination == null) "想保存原件，先选文件夹，再挑要导出的内容" else "已选好文件夹，打开后可以挑选要导出的内容", color = ApateColors.TextSecondary)
                }
            } else if (!wrapping || plan != null) item {
                Button({ if (wrapping) outer(false) else start() }, Modifier.fillMaxWidth().heightIn(min = 54.dp),
                    enabled = ready && secret.isNotEmpty() && destination != null && (if (wrapping) plan != null else confirm.isNotEmpty())) {
                    Text(if (creating) "加密并保存" else "生成并保存伪装文件")
                }
            }
            item {
                if (creating || wrapping) Text("用网盘或聊天软件传文件时，务必选择原件传输", color = ApateColors.TextSecondary)
                if (wrapping) Text("请保留标准加密文件，传输后再打开核对", color = ApateColors.TextSecondary)
                if (creating) Text("请记好密码，忘记后只能用恢复密钥打开", color = ApateColors.TextSecondary)
            }
        }
    }
    @Composable
    private fun Password(label: String, value: String, change: (String) -> Unit) {
        OutlinedTextField(value, { if (it.length <= 4096) change(it) }, Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp), label = { Text(label) }, singleLine = true, visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
    }

    @Composable
    private fun ColumnScope.Gallery(v: Vault) {
        var query by remember { mutableStateOf("") }
        var page by remember { mutableIntStateOf(0) }
        val filtered = remember(entries, query) { entries.filter { it.path.contains(query, ignoreCase = true) } }
        val rows = filtered.drop(page * 48).take(48)
        OutlinedTextField(query, { query = it; page = 0 }, Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp), label = { Text("搜索 ${entries.size} 项") }, singleLine = true)
        if (destination != null) {
            Spacer(Modifier.height(12.dp))
            Button({ exporting = entries }, Modifier.fillMaxWidth().heightIn(min = 52.dp), enabled = entries.isNotEmpty()) {
                Text("导出全部 · ${entries.size} 项")
            }
            TextButton({ chooseAfterPreview = true }) { Text("更换保存位置") }
        } else {
            TextButton({ chooseAfterPreview = true }) { Text("转到保存模式") }
        }
        LazyColumn(Modifier.weight(1f)) {
            if (rows.isEmpty()) item { Text(if (query.isEmpty()) "文件夹里还没内容" else "没找到，换个名字试试", color = ApateColors.TextSecondary) }
            items(rows, key = { it.id }) { row ->
                val canPreview = !row.folder && (row.isPhoto || row.isVideo)
                Row(Modifier.fillMaxWidth().clickable(enabled = canPreview, onClickLabel = "预览") {
                    playback = if (row.isVideo) Playback(v, row) else null
                    preview = row
                }.padding(vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (row.isPhoto && !row.folder) Picture(v, row, true)
                    Column(Modifier.weight(1f).padding(horizontal = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(row.path, maxLines = 3, overflow = TextOverflow.Ellipsis)
                        val size = android.text.format.Formatter.formatFileSize(this@VaultActivity, row.length)
                        Text(when {
                            row.folder -> "文件夹"
                            canPreview -> "$size · 点按预览"
                            else -> "$size · 导出后查看"
                        }, color = ApateColors.TextSecondary, fontSize = 13.sp)
                    }
                    if (destination != null) TextButton({
                        exporting = if (row.folder) entries.filter { it.id == row.id || it.path.startsWith(row.path + "/") }
                            else listOf(row)
                    }) { Text("导出") }
                }
                HorizontalDivider(color = ApateColors.BorderSubtle, thickness = Dp.Hairline)
            }
        }
        if (filtered.size > 48) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            TextButton({ page-- }, enabled = page > 0) { Text("上一页") }
            Text("${page + 1} / ${(filtered.size + 47) / 48}")
            TextButton({ page++ }, enabled = (page + 1) * 48 < filtered.size) { Text("下一页") }
        }
    }
}

@Composable
internal fun FeedbackDialog(title: String, text: String, action: String = "知道了", dismiss: () -> Unit) {
    AlertDialog(
        properties = DialogProperties(securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
        onDismissRequest = { if (action != "已检查") dismiss() },
        shape = RoundedCornerShape(26.dp),
        containerColor = ApateColors.PanelStrong,
        title = { Text(title, color = ApateColors.TextPrimary, fontSize = 22.sp) },
        text = { Text(text, color = ApateColors.TextSecondary, fontSize = 16.sp, lineHeight = 25.sp) },
        confirmButton = { TextButton(dismiss) { Text(action) } },
    )
}
