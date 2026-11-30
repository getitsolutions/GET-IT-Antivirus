package com.mobisafe.app.scanner

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.IOException

/** SHA-256 hashes of known malware: built-in list + lists the user imports. */
object SignatureDb {
    private const val USER_FILE = "signatures_user.txt"
    private const val CLOUD_FILE = "signatures_cloud.txt"
    private const val CLOUD_MAX = 60_000
    const val FEED_FILE = "signatures_feed.txt"
    private val HEX = Regex("\\b[a-fA-F0-9]{64}\\b")
    @Volatile private var cache: Set<String>? = null

    fun load(ctx: Context): Set<String> {
        cache?.let { return it }
        synchronized(this) {
            cache?.let { return it }
            val set = HashSet<String>()
            try {
                ctx.assets.open("malware_hashes.txt").bufferedReader().useLines { lines -> lines.forEach { addFrom(it, set) } }
            } catch (e: IOException) { /* no built-in list */ }
            val f = File(ctx.filesDir, USER_FILE)
            if (f.exists()) f.useLines { lines -> lines.forEach { addFrom(it, set) } }
            val ff = File(ctx.filesDir, FEED_FILE)
            if (ff.exists()) ff.useLines { lines -> lines.forEach { addFrom(it, set) } }
            val cf = File(ctx.filesDir, CLOUD_FILE)
            if (cf.exists()) cf.useLines { lines -> lines.forEach { addFrom(it, set) } }
            cache = set
            return set
        }
    }

    private fun addFrom(line: String, set: MutableSet<String>) {
        if (line.trimStart().startsWith("#")) return
        HEX.findAll(line).forEach { set.add(it.value.lowercase()) }
    }

    /** Imports any SHA-256 values found in a .txt / .csv (e.g. a MalwareBazaar export). Returns how many were new. */
    fun importFrom(ctx: Context, reader: BufferedReader): Int {
        val existing = load(ctx)
        val fresh = LinkedHashSet<String>()
        reader.useLines { lines ->
            lines.forEach { line ->
                if (!line.trimStart().startsWith("#")) {
                    HEX.findAll(line).forEach { m ->
                        val h = m.value.lowercase()
                        if (h !in existing) fresh.add(h)
                    }
                }
            }
        }
        if (fresh.isNotEmpty()) {
            File(ctx.filesDir, USER_FILE).appendText(fresh.joinToString("\n", postfix = "\n"))
            synchronized(this) { cache = null }
        }
        return fresh.size
    }

    /** Adds signatures downloaded from Mobisafe Cloud (keeps the newest $CLOUD_MAX). Returns how many were new. */
    @Synchronized
    fun addCloud(ctx: Context, hashes: List<String>): Int {
        val existing = load(ctx)
        val fresh = hashes.map { it.lowercase() }.filter { HEX.matches(it) && it !in existing }.distinct()
        if (fresh.isEmpty()) return 0
        val f = File(ctx.filesDir, CLOUD_FILE)
        f.appendText(fresh.joinToString("\n", postfix = "\n"))
        val lines = f.readLines()
        if (lines.size > CLOUD_MAX) f.writeText(lines.takeLast(CLOUD_MAX).joinToString("\n", postfix = "\n"))
        synchronized(this) { cache = null }
        return fresh.size
    }

    /** Call after replacing the threat-feed signature file. */
    fun reload() = synchronized(this) { cache = null }

    fun count(ctx: Context) = load(ctx).size
}
