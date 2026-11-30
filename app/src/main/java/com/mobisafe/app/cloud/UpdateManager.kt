package com.mobisafe.app.cloud

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.mobisafe.app.BuildConfig
import com.mobisafe.app.util.Prefs
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * In-app updates: checks for a newer Mobisafe APK (through Mobisafe Cloud, or straight from
 * GitHub Releases when no cloud is set up), downloads it and opens Android's installer.
 */
object UpdateManager {

    data class Update(val versionCode: Int, val versionName: String, val apkUrl: String, val notes: String)

    /** Blocking. Stores and returns an update if a newer version exists. */
    fun check(c: Context): Update? {
        val info: JSONObject? = CloudClient.get(c, "/v1/app-version")?.takeIf { it.optInt("versionCode") > 0 }
            ?: githubLatest()
        Prefs.setLastUpdateCheckMs(c, System.currentTimeMillis())
        if (info == null) return null
        val code = info.optInt("versionCode")
        val url = info.optString("apkUrl")
        if (code <= BuildConfig.VERSION_CODE || !url.startsWith("https://")) {
            Prefs.setAvailableUpdate(c, null)
            return null
        }
        val u = Update(code, info.optString("versionName", code.toString()), url, info.optString("notes"))
        Prefs.setAvailableUpdate(c, JSONObject().put("code", u.versionCode).put("name", u.versionName).put("url", u.apkUrl).put("notes", u.notes).toString())
        return u
    }

    fun available(c: Context): Update? {
        val s = Prefs.availableUpdate(c) ?: return null
        return try {
            val o = JSONObject(s)
            Update(o.getInt("code"), o.optString("name"), o.getString("url"), o.optString("notes"))
                .takeIf { it.versionCode > BuildConfig.VERSION_CODE }
        } catch (e: Exception) {
            null
        }
    }

    fun isDue(c: Context) = System.currentTimeMillis() - Prefs.lastUpdateCheckMs(c) > 60 * 60 * 1000L // every hour

    private fun githubLatest(): JSONObject? {
        if (BuildConfig.UPDATE_REPO.isBlank()) return null
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("https://api.github.com/repos/${BuildConfig.UPDATE_REPO}/releases/latest").openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("accept", "application/vnd.github+json")
                setRequestProperty("user-agent", "Mobisafe")
            }
            if (conn.responseCode != 200) return null
            val rel = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            val code = Regex("(\\d+)$").find(rel.optString("tag_name"))?.value?.toInt() ?: return null
            val assets = rel.optJSONArray("assets") ?: return null
            var apk: String? = null
            for (i in 0 until assets.length()) {
                val a = assets.getJSONObject(i)
                if (a.optString("name").endsWith(".apk", true)) apk = a.optString("browser_download_url")
            }
            JSONObject().put("versionCode", code).put("versionName", rel.optString("name")).put("apkUrl", apk ?: "")
                .put("notes", rel.optString("body").take(500))
        } catch (e: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    /** Blocking. Downloads the APK and checks it really is a newer Mobisafe. Returns the file or null. */
    fun download(c: Context, u: Update, progress: (Int) -> Unit): File? {
        val dir = File(c.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val out = File(dir, "Mobisafe-${u.versionCode}.apk")
        var conn: HttpURLConnection? = null
        try {
            var url = URL(u.apkUrl)
            // GitHub redirects to its file server; follow up to 5 https redirects.
            for (hop in 0 until 5) {
                conn = (url.openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 15_000
                    readTimeout = 30_000
                    setRequestProperty("user-agent", "Mobisafe")
                }
                val code = conn.responseCode
                if (code in 300..399) {
                    val next = conn.getHeaderField("Location") ?: return null
                    conn.disconnect()
                    url = URL(url, next)
                    if (url.protocol != "https") return null
                    continue
                }
                if (code != 200) return null
                val total = conn.contentLengthLong
                conn.inputStream.use { input ->
                    out.outputStream().use { o ->
                        val buf = ByteArray(64 * 1024)
                        var done = 0L
                        while (true) {
                            val r = input.read(buf)
                            if (r < 0) break
                            o.write(buf, 0, r)
                            done += r
                            if (total > 0) progress((done * 100 / total).toInt())
                        }
                    }
                }
                break
            }
        } catch (e: Exception) {
            out.delete()
            return null
        } finally {
            conn?.disconnect()
        }
        // Safety: it must be Mobisafe itself, and newer.
        @Suppress("DEPRECATION")
        val pi = c.packageManager.getPackageArchiveInfo(out.absolutePath, 0)
        @Suppress("DEPRECATION")
        val code = pi?.let { if (Build.VERSION.SDK_INT >= 28) it.longVersionCode.toInt() else it.versionCode } ?: 0
        if (pi == null || pi.packageName != c.packageName || code <= BuildConfig.VERSION_CODE) {
            out.delete()
            return null
        }
        return out
    }

    /** Opens Android's installer for the downloaded APK (asks for the one-time "install updates" permission first). */
    fun install(a: Activity, apk: File): Boolean {
        if (!a.packageManager.canRequestPackageInstalls()) {
            a.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${a.packageName}")))
            return false
        }
        val uri = FileProvider.getUriForFile(a, "${a.packageName}.files", apk)
        a.startActivity(
            Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        )
        return true
    }
}
