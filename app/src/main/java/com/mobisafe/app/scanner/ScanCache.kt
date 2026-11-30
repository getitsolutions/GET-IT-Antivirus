package com.mobisafe.app.scanner

import android.content.Context
import java.io.File

/**
 * Remembers files that were checked and found clean (path + size + last-modified).
 * A file that hasn't changed is not read again — unless the virus signatures or rules changed,
 * which clears the cache so everything is re-checked against the new knowledge.
 */
class ScanCache(private val ctx: Context, private val knowledgeVersion: String) {
    private val file = File(ctx.filesDir, "scan_cache.txt")
    private val clean = HashMap<String, String>()
    private var dirty = false

    init {
        try {
            if (file.exists()) {
                val lines = file.readLines()
                if (lines.firstOrNull() == "v:$knowledgeVersion") {
                    for (i in 1 until lines.size) {
                        val l = lines[i]
                        val tab = l.lastIndexOf('\t')
                        if (tab > 0) clean[l.substring(0, tab)] = l.substring(tab + 1)
                    }
                }
            }
        } catch (e: Exception) {
            clean.clear()
        }
    }

    private fun stamp(f: File) = "${f.length()}:${f.lastModified()}"

    fun isKnownClean(f: File): Boolean = clean[f.absolutePath] == stamp(f)

    fun markClean(f: File) {
        clean[f.absolutePath] = stamp(f)
        dirty = true
    }

    fun forget(f: File) {
        if (clean.remove(f.absolutePath) != null) dirty = true
    }

    fun save() {
        if (!dirty) return
        try {
            val entries = clean.entries.toList().takeLast(MAX)
            file.bufferedWriter().use { w ->
                w.write("v:$knowledgeVersion\n")
                entries.forEach { (k, v) -> w.write(k); w.write("\t"); w.write(v); w.write("\n") }
            }
            dirty = false
        } catch (e: Exception) { }
    }

    companion object {
        private const val MAX = 80_000
        fun clear(c: Context) { File(c.filesDir, "scan_cache.txt").delete() }
    }
}
