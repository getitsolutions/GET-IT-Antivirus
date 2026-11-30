package com.mobisafe.app.util

import android.content.Context
import com.mobisafe.app.model.Severity
import org.json.JSONObject
import java.io.File

/** Everything Mobisafe found or blocked, newest last (kept on the phone only, last 300 events). */
object HistoryLog {
    data class Event(val time: Long, val title: String, val detail: String, val severity: Severity)

    private const val FILE = "history.jsonl"
    private const val MAX = 300

    @Synchronized
    fun add(c: Context, title: String, detail: String, severity: Severity) {
        try {
            val f = File(c.applicationContext.filesDir, FILE)
            f.appendText(
                JSONObject().put("t", System.currentTimeMillis()).put("title", title.take(200))
                    .put("detail", detail.take(600)).put("sev", severity.name).toString() + "\n"
            )
            val lines = f.readLines()
            if (lines.size > MAX + 50) f.writeText(lines.takeLast(MAX).joinToString("\n", postfix = "\n"))
        } catch (e: Exception) { }
    }

    @Synchronized
    fun all(c: Context): List<Event> {
        val f = File(c.filesDir, FILE)
        if (!f.exists()) return emptyList()
        return f.readLines().mapNotNull { l ->
            try {
                val o = JSONObject(l)
                Event(o.getLong("t"), o.getString("title"), o.optString("detail"),
                    try { Severity.valueOf(o.optString("sev")) } catch (e: Exception) { Severity.INFO })
            } catch (e: Exception) {
                null
            }
        }.reversed()
    }

    @Synchronized
    fun clear(c: Context) { File(c.filesDir, FILE).delete() }
}
