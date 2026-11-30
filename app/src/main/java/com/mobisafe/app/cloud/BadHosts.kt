package com.mobisafe.app.cloud

import android.content.Context
import java.io.File

/** Websites currently spreading malware or phishing, from the Mobisafe threat feed (checked on the phone). */
object BadHosts {
    private const val FILE = "bad_hosts.txt"
    @Volatile private var set: Set<String>? = null
    @Volatile private var appContext: Context? = null

    fun init(c: Context) { appContext = c.applicationContext }

    private fun load(): Set<String> {
        set?.let { return it }
        synchronized(this) {
            set?.let { return it }
            val f = appContext?.let { File(it.filesDir, FILE) }
            val s = if (f != null && f.exists()) f.readLines().map { it.trim().lowercase() }.filter { it.isNotEmpty() && !it.startsWith("#") }.toHashSet()
            else HashSet()
            set = s
            return s
        }
    }

    /** True if [host] or any parent domain of it is listed (sub.evil.top -> evil.top). */
    fun contains(host: String): Boolean {
        val s = load()
        if (s.isEmpty()) return false
        var h = host.lowercase().removePrefix("www.")
        while (h.contains('.')) {
            if (h in s) return true
            h = h.substringAfter('.')
        }
        return false
    }

    fun count(): Int = load().size

    fun file(c: Context) = File(c.filesDir, FILE)

    fun reload() = synchronized(this) { set = null }
}
