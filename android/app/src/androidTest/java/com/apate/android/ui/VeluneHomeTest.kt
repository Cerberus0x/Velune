package com.apate.android.ui

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.unit.dp
import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createComposeRule
import com.apate.android.vault.VaultActivity
import com.apate.android.ui.theme.ApateTheme
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class VeluneHomeTest {
    @get:Rule val rule = createComposeRule()
    @Test fun workScreenWithAndWithoutAlerts() {
        var backgrounded = false
        var cancelled = false
        val preview = androidx.compose.runtime.mutableStateOf(com.apate.android.vault.Work(
            phase = 1, done = 256L shl 20, total = 384L shl 20,
            background = true, notify = true, started = android.os.SystemClock.elapsedRealtime() - 23000))
        rule.setContent {
            ApateTheme {
                androidx.compose.material3.Surface(color = com.apate.android.ui.theme.ApateColors.Background,
                    contentColor = com.apate.android.ui.theme.ApateColors.TextPrimary,
                    modifier = androidx.compose.ui.Modifier.fillMaxSize()) {
                    androidx.compose.foundation.layout.Box(androidx.compose.ui.Modifier.fillMaxSize()
                        .background(androidx.compose.ui.graphics.Brush.verticalGradient(listOf(
                            androidx.compose.ui.graphics.Color(0xff0b1e46), com.apate.android.ui.theme.ApateColors.DeepBackground)))
                        .safeDrawingPadding().padding(horizontal = 20.dp)) {
                        com.apate.android.vault.WorkScreen(preview.value, { cancelled = true }) { backgrounded = true }
                    }
                }
            }
        }
        rule.onNodeWithText("66%").assertIsDisplayed()
        rule.onNodeWithText("可以切到其他应用，完成后会通知你").assertIsDisplayed()
        if (InstrumentationRegistry.getArguments().getString("syntheticScreen") == "yes") {
            val image = rule.onRoot().captureToImage().asAndroidBitmap()
            InstrumentationRegistry.getInstrumentation().targetContext.cacheDir.resolve("synthetic-progress.png").outputStream().use {
                image.compress(Bitmap.CompressFormat.PNG, 100, it)
            }
        }
        rule.onNodeWithText("转到后台").performClick()
        rule.runOnIdle {
            assertTrue(backgrounded)
            preview.value = preview.value.copy(phase = 2, done = 0, total = 0, notify = false)
        }
        rule.onNodeWithText("可以切到其他应用，回来查看进度").assertIsDisplayed()
        rule.onNodeWithText("66%").assertDoesNotExist()
        rule.onNodeWithText("取消加密").performClick()
        rule.onNodeWithText("停止").performClick()
        rule.runOnIdle { assertTrue(cancelled) }
    }

    @Test fun directRoutesAndRecoveryGate() {
        var choice = -1
        rule.setContent { ApateTheme { VeluneHome({ choice = it }) { choice = 3 } } }
        listOf("打开文件", "加密文件", "伪装外观", "旧版 Apate 文件").forEachIndexed { i, text ->
            rule.onNodeWithText(text).performScrollTo().performClick()
            rule.runOnIdle { assertEquals(i, choice) }
        }
        val ready = ApateUiState(recoveryState = RecoveryState.None)
        assertTrue(ready.canEnterVault())
        assertFalse(ApateUiState().canEnterVault())
        assertFalse(ready.copy(operation = OperationUiState.Processing()).canEnterVault())
        assertFalse(ready.copy(showConfirmation = true).canEnterVault())
    }
}

class VeluneModeTest {
    @Test fun lockedRouteScreens() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        for (mode in listOf(0,1,2,99)) {
            val intent = Intent(context, VaultActivity::class.java).putExtra(VaultActivity.MODE, mode).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ActivityScenario.launch<VaultActivity>(intent).use { scene ->
                inst.waitForIdleSync()
                Thread.sleep(500)
                scene.onActivity { activity ->
                    assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
                    if (InstrumentationRegistry.getArguments().getString("emptyScreens") == "yes") {
                        // Only the freshly launched empty form, before any file or credential input.
                        val view = activity.window.decorView
                        val image = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
                        view.draw(Canvas(image))
                        context.cacheDir.resolve("empty-$mode.png").outputStream().use {
                            image.compress(Bitmap.CompressFormat.PNG, 100, it)
                        }
                        image.recycle()
                    }
                }
            }
        }
    }
}
