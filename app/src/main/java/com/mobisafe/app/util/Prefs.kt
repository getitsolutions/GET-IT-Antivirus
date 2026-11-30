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

    // ---- Mobisafe Cloud ----
    fun cloudEnabled(c: Context) = sp(c).getBoolean("cloud_enabled", true)
    fun setCloudEnabled(c: Context, on: Boolean) = sp(c).edit().putBoolean("cloud_enabled", on).apply()
    fun cloudUrl(c: Context): String = sp(c).getString("cloud_url", "") ?: ""
    fun setCloudUrl(c: Context, url: String) = sp(c).edit().putString("cloud_url", url.trim()).apply()
    fun rulesVersion(c: Context) = sp(c).getLong("rules_version", 0L)
    fun setRulesVersion(c: Context, v: Long) = sp(c).edit().putLong("rules_version", v).apply()
    fun signatureCursor(c: Context) = sp(c).getLong("sig_cursor", 0L)
    fun setSignatureCursor(c: Context, v: Long) = sp(c).edit().putLong("sig_cursor", v).apply()
    fun cloudStatus(c: Context): String? = sp(c).getString("cloud_status", null)
    fun setCloudStatus(c: Context, s: String) = sp(c).edit().putString("cloud_status", s).apply()
    fun lastCloudSyncMs(c: Context) = sp(c).getLong("cloud_sync_ms", 0L)
    fun setLastCloudSyncMs(c: Context, v: Long) = sp(c).edit().putLong("cloud_sync_ms", v).apply()
    fun lastUpdateCheckMs(c: Context) = sp(c).getLong("update_check_ms", 0L)
    fun setLastUpdateCheckMs(c: Context, v: Long) = sp(c).edit().putLong("update_check_ms", v).apply()
    fun availableUpdate(c: Context): String? = sp(c).getString("available_update", null)
    fun setAvailableUpdate(c: Context, json: String?) = sp(c).edit().putString("available_update", json).apply()
    fun notifiedUpdate(c: Context) = sp(c).getInt("notified_update", 0)
    fun setNotifiedUpdate(c: Context, v: Int) = sp(c).edit().putInt("notified_update", v).apply()

    fun feedVersion(c: Context, part: String): String = sp(c).getString("feed_$part", "") ?: ""
    fun setFeedVersion(c: Context, part: String, v: String) = sp(c).edit().putString("feed_$part", v).apply()

    fun spyIssues(c: Context) = sp(c).getInt("spy_issues", -1)
    fun setSpyIssues(c: Context, n: Int) = sp(c).edit().putInt("spy_issues", n).apply()

    fun lastWeeklyReportMs(c: Context) = sp(c).getLong("weekly_report_ms", 0L)
    fun setLastWeeklyReportMs(c: Context, v: Long) = sp(c).edit().putLong("weekly_report_ms", v).apply()

    /** Spoken warning ("Your mobile is not safe…") after the buzzer. */
    fun voiceWarning(c: Context) = sp(c).getBoolean("voice_warning", true)
    fun setVoiceWarning(c: Context, on: Boolean) = sp(c).edit().putBoolean("voice_warning", on).apply()
    fun voiceHindi(c: Context) = sp(c).getBoolean("voice_hindi", false)
    fun setVoiceHindi(c: Context, on: Boolean) = sp(c).edit().putBoolean("voice_hindi", on).apply()

    // ---- live dashboard ----
    fun liveChecked(c: Context) = sp(c).getLong("live_checked", 0L)
    @Synchronized fun addLiveChecked(c: Context, n: Int) { if (n > 0) sp(c).edit().putLong("live_checked", liveChecked(c) + n).apply() }
    fun liveStatus(c: Context): String? = sp(c).getString("live_status", null)
    fun setLiveStatus(c: Context, s: String) = sp(c).edit().putString("live_status", s).putLong("live_status_ms", System.currentTimeMillis()).apply()
    fun liveStatusMs(c: Context) = sp(c).getLong("live_status_ms", 0L)

    fun lastScan(c: Context): String? = sp(c).getString("last_scan", null)
    fun setLastScan(c: Context, text: String) = sp(c).edit().putString("last_scan", text).apply()
}
