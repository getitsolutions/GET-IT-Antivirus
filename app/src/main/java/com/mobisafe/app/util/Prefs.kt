package com.mobisafe.app.util

import android.content.Context

object Prefs {
    private fun sp(c: Context) = c.getSharedPreferences("shield", Context.MODE_PRIVATE)

    fun realtime(c: Context) = sp(c).getBoolean("realtime", false)
    fun setRealtime(c: Context, on: Boolean) = sp(c).edit().putBoolean("realtime", on).apply()

    fun autoQuarantine(c: Context) = sp(c).getBoolean("auto_quarantine", true)
    fun setAutoQuarantine(c: Context, on: Boolean) = sp(c).edit().putBoolean("auto_quarantine", on).apply()

    /** Delete harmful files permanently instead of moving them to quarantine. */
    fun autoDelete(c: Context) = sp(c).getBoolean("auto_delete", false)
    fun setAutoDelete(c: Context, on: Boolean) = sp(c).edit().putBoolean("auto_delete", on).apply()

    /** Siren + pop-up for harmful WhatsApp messages (needs notification access). */
    fun messageGuard(c: Context) = sp(c).getBoolean("message_guard", false)
    fun setMessageGuard(c: Context, on: Boolean) = sp(c).edit().putBoolean("message_guard", on).apply()

    fun alarmSound(c: Context) = sp(c).getBoolean("alarm_sound", true)
    fun setAlarmSound(c: Context, on: Boolean) = sp(c).edit().putBoolean("alarm_sound", on).apply()

    fun ignored(c: Context): Set<String> = sp(c).getStringSet("ignored", emptySet()) ?: emptySet()
    fun addIgnored(c: Context, path: String) {
        val s = HashSet(ignored(c))
        s.add(path)
        sp(c).edit().putStringSet("ignored", s).apply()
    }

    /** Problems already alerted about, so the siren doesn't repeat for the same app every few hours. */
    fun alertedKeys(c: Context): Set<String> = sp(c).getStringSet("alerted", emptySet()) ?: emptySet()
    fun setAlertedKeys(c: Context, keys: Set<String>) = sp(c).edit().putStringSet("alerted", HashSet(keys)).apply()

    fun lastAppCheck(c: Context): String? = sp(c).getString("last_app_check", null)
    fun setLastAppCheck(c: Context, text: String) = sp(c).edit().putString("last_app_check", text).apply()

    fun lastScan(c: Context): String? = sp(c).getString("last_scan", null)
    fun setLastScan(c: Context, text: String) = sp(c).edit().putString("last_scan", text).apply()
}
