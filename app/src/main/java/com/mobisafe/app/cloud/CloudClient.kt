package com.mobisafe.app.cloud

import android.content.Context
import com.mobisafe.app.BuildConfig
import com.mobisafe.app.util.Prefs
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Talks to Mobisafe Cloud. Only fingerprints (SHA-256 of files), web links and anonymous counters
 * are ever sent — never messages, files, contacts or the phone number.
 * Every call blocks, so call it from a background thread.
 */
object CloudClient {

    data class Verdict(val malicious: Boolean, val reasons: List<String>)

    fun baseUrl(c: Context): String? {
        val u = Prefs.cloudUrl(c).ifBlank { BuildConfig.CLOUD_URL }.trim().trimEnd('/')
        return u.takeIf { it.startsWith("https://") && it.length > 10 }
    }

    fun enabled(c: Context) = Prefs.cloudEnabled(c) && baseUrl(c) != null

    fun get(c: Context, path: String, timeoutMs: Int = 15_000): JSONObject? = request(c, "GET", path, null, timeoutMs)

    fun post(c: Context, path: String, body: JSONObject, timeoutMs: Int = 8_000): JSONObject? =
        request(c, "POST", path, body, timeoutMs)

    private fun request(c: Context, method: String, path: String, body: JSONObject?, timeoutMs: Int): JSONObject? {
        val base = baseUrl(c) ?: return null
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(base + path).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("accept", "application/json")
                setRequestProperty("user-agent", "Mobisafe/${BuildConfig.VERSION_NAME}")
                if (body != null) {
                    doOutput = true
                    setRequestProperty("content-type", "application/json")
                    outputStream.use { it.write(body.toString().toByteArray()) }
                }
            }
            if (conn.responseCode !in 200..299) return null
            JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        } catch (e: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    /** Asks the cloud whether any of these links are known phishing / malware. */
    fun checkUrls(c: Context, urls: List<String>): Map<String, Verdict> {
        if (!enabled(c) || urls.isEmpty()) return emptyMap()
        val res = post(c, "/v1/check-url", JSONObject().put("urls", JSONArray(urls.take(25)))) ?: return emptyMap()
        val arr = res.optJSONArray("results") ?: return emptyMap()
        val out = HashMap<String, Verdict>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val reasons = o.optJSONArray("reasons")
            out[o.optString("url")] = Verdict(
                o.optString("verdict") == "malicious",
                if (reasons == null) emptyList() else (0 until reasons.length()).map { reasons.optString(it) }
            )
        }
        return out
    }

    /** Asks the cloud whether these file fingerprints are known malware. Returns sha256 -> malware name. */
    fun checkHashes(c: Context, hashes: List<String>): Map<String, String> {
        if (!enabled(c) || hashes.isEmpty()) return emptyMap()
        val res = post(c, "/v1/check-hash", JSONObject().put("hashes", JSONArray(hashes.take(50)))) ?: return emptyMap()
        val arr = res.optJSONArray("results") ?: return emptyMap()
        val out = HashMap<String, String>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("verdict") == "malicious") {
                val name = o.optString("name").takeIf { it.isNotBlank() && it != "null" }
                out[o.optString("sha256")] = name ?: "known malware (${o.optString("source")})"
            }
        }
        return out
    }
}
