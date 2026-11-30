package com.mobisafe.app.cloud

import android.content.Context
import org.json.JSONObject
import java.util.UUID

/** Anonymous "threats blocked" counters for the Mobisafe Cloud dashboard. No personal data. */
object Stats {
    const val FILE_BLOCKED = "file_blocked"
    const val MESSAGE_ALARM = "message_alarm"
    const val APP_ALARM = "app_alarm"
    const val LINK_ALARM = "link_alarm"
    const val SCAN = "scan"
    private val KINDS = listOf(FILE_BLOCKED, MESSAGE_ALARM, APP_ALARM, LINK_ALARM, SCAN)

    private fun sp(c: Context) = c.getSharedPreferences("stats", Context.MODE_PRIVATE)

    @Synchronized
    fun add(c: Context, kind: String) {
        val p = sp(c)
        p.edit().putInt(kind, p.getInt(kind, 0) + 1).apply()
    }

    fun deviceId(c: Context): String {
        val p = sp(c)
        return p.getString("device", null) ?: UUID.randomUUID().toString().also { p.edit().putString("device", it).apply() }
    }

    /** Sends the counters (if there are any) and resets them when the cloud accepted them. */
    @Synchronized
    fun flush(c: Context) {
        val p = sp(c)
        val counts = JSONObject()
        KINDS.forEach { k -> p.getInt(k, 0).takeIf { it > 0 }?.let { counts.put(k, it) } }
        val res = CloudClient.post(c, "/v1/stats", JSONObject().put("device", deviceId(c)).put("counts", counts))
        if (res?.optBoolean("ok") == true) {
            val e = p.edit()
            KINDS.forEach { e.remove(it) }
            e.apply()
        }
    }
}
