package com.mobisafe.app.cloud

import com.mobisafe.app.BuildConfig
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/** Small blocking HTTPS helpers (call from a background thread). */
object Http {
    fun getText(url: String, timeoutMs: Int = 20_000): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = open(url, timeoutMs)
            if (conn.responseCode != 200) null else conn.inputStream.bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    /** Downloads to [dest] via a temp file, so a failed download never leaves half a file. */
    fun download(url: String, dest: File, timeoutMs: Int = 60_000): Boolean {
        val tmp = File(dest.parentFile, dest.name + ".part")
        var conn: HttpURLConnection? = null
        return try {
            conn = open(url, timeoutMs)
            if (conn.responseCode != 200) return false
            conn.inputStream.use { i -> tmp.outputStream().use { o -> i.copyTo(o) } }
            tmp.renameTo(dest) || run { tmp.copyTo(dest, overwrite = true); tmp.delete(); true }
        } catch (e: Exception) {
            tmp.delete()
            false
        } finally {
            conn?.disconnect()
        }
    }

    private fun open(url: String, timeoutMs: Int): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("user-agent", "Mobisafe/${BuildConfig.VERSION_NAME}")
            setRequestProperty("cache-control", "no-cache")
        }
}
