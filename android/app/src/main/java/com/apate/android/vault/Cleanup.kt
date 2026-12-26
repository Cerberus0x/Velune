package com.apate.android.vault

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.UUID

/** Only random operation markers survive process death. Never record names or grants.
 * Completion of a different job must not suppress an earlier cleanup warning. */
internal class Cleanup(context: Context, file: String = "vault-pending") {
    private val prefs = context.getSharedPreferences(file, Context.MODE_PRIVATE)
    companion object {
        private val live = mutableSetOf<String>()
        val warning = MutableStateFlow(false)
    }

    fun restore() = synchronized(live) { warning.value = prefs.all.keys.any { it !in live } }

    // Use the platform API here because KTX edit does not return commit success.
    @android.annotation.SuppressLint("UseKtx")
    fun begin(): String = synchronized(live) {
        val id = UUID.randomUUID().toString()
        if (!prefs.edit().putBoolean(id, true).commit()) throw VaultFailure(7)
        live.add(id)
        id
    }

    fun finish(id: String, clean: Boolean) = synchronized(live) {
        live.remove(id)
        if (clean) prefs.edit { remove(id) }
        restore()
    }

    fun acknowledge() = synchronized(live) {
        prefs.edit { prefs.all.keys.filterNot(live::contains).forEach { remove(it) } }
        restore()
    }
}
