package com.apate.android.vault

import android.content.ContentResolver
import android.os.Bundle
import android.net.Uri
import android.provider.DocumentsContract as Docs
import android.provider.DocumentsContract.Document as Doc
import java.security.MessageDigest
import java.util.UUID

/** Read from a user grant only. Write to a new subtree on local Android storage.
 * No persisted grants, no replacement, and no writes to the archive being read. */
internal fun requireComplete(extras: Bundle) {
    if (extras.containsKey(Docs.EXTRA_ERROR)) throw VaultFailure(7)
    if (extras.getBoolean(Docs.EXTRA_LOADING)) throw VaultFailure(10)
}
internal const val STANDARD_SUFFIX = "velune"

internal class Documents(private val resolver: ContentResolver, private val vault: Vault, private val cleanup: Cleanup) {
    // The saved URI stays in memory only for this operation and its short result handoff.
    var createdFile: Uri? = null
        private set
    var headerFingerprint: ByteArray? = null
        private set
    private fun root(tree: Uri) = Docs.buildDocumentUriUsingTree(tree, Docs.getTreeDocumentId(tree))
    private fun component(name: String?): String {
        if (name.isNullOrBlank() || name == "." || name == ".." || '/' in name || '\\' in name ||
            '\u0000' in name || name.toByteArray().size > 255) throw VaultFailure(15)
        return name
    }

    private fun name(uri: Uri): String = resolver.query(uri, arrayOf(Doc.COLUMN_DISPLAY_NAME), null, null, null)?.use {
        if (!it.moveToFirst()) throw VaultFailure(7)
        component(it.getString(0))
    } ?: throw VaultFailure(7)

    fun sources(files: List<Uri>, folder: Uri?, context: android.content.Context): Sources {
        val rows = mutableListOf<Source>()
        val visited = mutableSetOf<String>()
        var bytes = 0
        fun add(path: String, uri: Uri?) {
            vault.ensureOpen()
            bytes += path.toByteArray().size
            if (rows.size >= 10_000 || bytes > 4 * 1024 * 1024) throw VaultFailure(6)
            rows.add(Source(path, uri))
        }
        fun walk(parent: Uri, prefix: String, depth: Int) {
            val ident = Docs.getDocumentId(parent)
            if (depth > 32 || !visited.add(ident)) throw VaultFailure(15)
            add(prefix, null)
            val children = Docs.buildChildDocumentsUriUsingTree(parent, ident)
            val columns = arrayOf(Doc.COLUMN_DOCUMENT_ID, Doc.COLUMN_DISPLAY_NAME, Doc.COLUMN_MIME_TYPE)
            resolver.query(children, columns, null, null, null)?.use { c ->
                while (c.moveToNext()) {
                    val uri = Docs.buildDocumentUriUsingTree(parent, c.getString(0))
                    val path = prefix + component(c.getString(1))
                    if (c.getString(2) == Doc.MIME_TYPE_DIR) walk(uri, "$path/", depth + 1)
                    else add(path, uri)
                }
                requireComplete(c.extras)
            } ?: throw VaultFailure(7)
        }
        if (folder != null) root(folder).let { walk(it, name(it) + "/", 1) }
        else files.forEach { add(name(it), it) }
        if (rows.map { it.path.removeSuffix("/") }.toSet().size != rows.size) throw VaultFailure(15)
        return Sources(rows, resolver, context)
    }

    private fun fresh(parent: Uri, label: String, directory: Boolean): Uri {
        vault.ensureOpen()
        val type = if (directory) Doc.MIME_TYPE_DIR else "application/octet-stream"
        return Docs.createDocument(resolver, parent, type, component(label)) ?: throw VaultFailure(7)
    }

    // Some local providers unlink a file and then report a failed delete. Only
    // suppress the warning after a complete, readable parent listing proves absence.
    private fun removed(tree: Uri, tmp: Uri): Boolean {
        if (runCatching { Docs.deleteDocument(resolver, tmp) }.getOrDefault(false)) return true
        return runCatching {
            val parent = root(tree)
            val id = Docs.getDocumentId(tmp)
            val children = Docs.buildChildDocumentsUriUsingTree(parent, Docs.getDocumentId(parent))
            val columns = arrayOf(Doc.COLUMN_DOCUMENT_ID)
            resolver.query(parent, columns, null, null, null)?.use { c ->
                requireComplete(c.extras)
                check(c.moveToFirst() && c.getString(0) == Docs.getDocumentId(parent))
            } ?: return false
            resolver.query(children, columns, null, null, null)?.use { c ->
                requireComplete(c.extras)
                while (c.moveToNext()) if (c.isNull(0) || c.getString(0) == id) return false
                requireComplete(c.extras)
                true
            } ?: false
        }.getOrDefault(false)
    }

    private fun <T> publish(tree: Uri, folder: Boolean, suffix: String = STANDARD_SUFFIX, publication: SaveProgress? = null, write: (Uri) -> T): Pair<String, T> {
        if (tree.authority != "com.android.externalstorage.documents") throw VaultFailure(10)
        val base = "Velune-" + UUID.randomUUID().toString().take(12)
        val label = if (folder) base else "$base.$suffix"
        val ticket = cleanup.begin()
        val tmp = try { fresh(root(tree), "$base.partial", folder) }
            catch (e: Exception) { cleanup.finish(ticket, false); throw e }
        val result: T
        try {
            result = write(tmp)
            // A grant can disappear during readback, after the last archive read.
            vault.checkAccess()
            if (publication != null) {
                publication.update(102)
                vault.checkAccess()
                vault.beginPublication()
                publication.update(103)
            }
            val saved = Docs.renameDocument(resolver, tmp, label) ?: throw VaultFailure(7)
            // The provider may have assigned a different final name. Never remove
            // a renamed document just because the last display-name query failed.
            if (!folder && suffix == STANDARD_SUFFIX) createdFile = saved
            cleanup.finish(ticket, true)
            return (runCatching { name(saved) }.getOrNull() ?: base) to result
        } catch (e: Exception) {
            val deleted = removed(tree, tmp)
            cleanup.finish(ticket, deleted)
            if (!deleted) throw VaultFailure(18)
            throw e
        }
    }

    fun create(tree: Uri, sources: Sources, pass: ByteArray, progress: WorkProgress? = null): Pair<String, String> =
        publish(tree, false, publication = SaveProgress { if (it == 103) progress?.update(4, 0, 0) }) { tmp ->
            val key = resolver.openFileDescriptor(tmp, "rw")?.use { vault.create(it, sources, pass, progress) }
                ?: throw VaultFailure(7)
            progress?.update(3, 0, 0)
            // Reopen via SAF after close, independently exercise the recovery credential.
            vault.ensureOpen()
            val count = resolver.openFileDescriptor(tmp, "r")?.use {
                headerFingerprint = it.headerDigest()
                vault.unlock(it, key.toByteArray(), true)
            }
            if (count != sources.entries.size) throw VaultFailure(2)
            vault.verify(progress)
            key
        }

    fun saveCover(tree: Uri, source: android.os.ParcelFileDescriptor, cover: android.os.ParcelFileDescriptor,
                  plan: CoverPlan, pass: ByteArray, recovery: Boolean, grant: ReadGrant,
                  progress: SaveProgress): String {
        if (!grant.valid()) throw VaultFailure(9)
        vault.ensureOpen()
        if (vault.fingerprint(source, plan.snapshot, grant) != plan.sourceHash ||
            vault.fingerprint(cover, plan.cover, grant) != plan.coverHash) throw VaultFailure(12)
        return publish(tree, false, plan.suffix, progress) { tmp ->
            val written = resolver.openFileDescriptor(tmp, "rw")?.use { out ->
                vault.writeCover(source, cover, out, plan, grant, progress)
            } ?: throw VaultFailure(7)
            progress.update(101)
            if (!grant.valid()) throw VaultFailure(9)
            resolver.openFileDescriptor(tmp, "r")?.use {
                if (vault.fingerprint(it, plan.total, grant) != written) throw VaultFailure(12)
                vault.unlock(it, pass, recovery, grant)
                vault.verify()
                if (vault.fingerprint(it, plan.total, grant) != written) throw VaultFailure(12)
            } ?: throw VaultFailure(7)
            vault.checkAccess()
        }.first
    }

    fun export(tree: Uri, items: List<Entry>, progress: WorkProgress? = null): String {
        if (items.isEmpty()) throw VaultFailure(17)
        vault.verify(progress)
        val total = items.filterNot { it.folder }.sumOf { it.length } * 2
        var done = 0L
        var last = 0L
        fun advance(n: Int) {
            done += n
            if (done == total || done - last >= 262144) {
                last = done
                progress?.update(5, done, total)
            }
        }
        progress?.update(5, 0, total)
        return publish(tree, true) { tmp ->
            val dirs = mutableMapOf("" to tmp)
            fun child(parent: Uri, segment: String, folder: Boolean): Uri {
                val uri = fresh(parent, segment, folder)
                if (name(uri) != segment) throw VaultFailure(15)
                return uri
            }
            for (entry in items) {
                vault.ensureOpen()
                val segments = entry.mapped.split('/')
                var parent = tmp
                var path = ""
                for (segment in segments.take(if (entry.folder) segments.size else segments.size - 1)) {
                    path += "/$segment"
                    parent = dirs.getOrPut(path) { child(parent, segment, true) }
                }
                if (!entry.folder) {
                    val target = child(parent, segments.last(), false)
                    resolver.openOutputStream(target, "w")?.use { vault.write(entry, it, ::advance) } ?: throw VaultFailure(7)
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(65536)
                    try {
                        resolver.openInputStream(target)?.use { input ->
                            while (true) {
                                vault.ensureOpen()
                                val n = input.read(buffer)
                                if (n < 0) break
                                digest.update(buffer, 0, n)
                                advance(n)
                            }
                        } ?: throw VaultFailure(7)
                        if (!MessageDigest.isEqual(entry.sha, digest.digest())) throw VaultFailure(2)
                    } finally { buffer.fill(0) }
                }
            }
        }.first
    }
}

// Includes both credential slots of a newly created two-slot file.
internal fun android.os.ParcelFileDescriptor.headerDigest(): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(prefixBytes(316).also { if (it.size != 316) throw VaultFailure(2) })
