package com.mobisafe.app.util

import android.app.KeyguardManager
import android.content.Context
import androidx.core.app.NotificationManagerCompat

/** The phone's security score (0–100) and the most useful things to fix. */
object Score {
    data class Result(val score: Int, val tips: List<String>)

    fun compute(c: Context): Result {
        var score = 100
        val tips = mutableListOf<String>()
        val access = Storage.hasAccess(c)
        if (!access) { score -= 25; tips.add("Allow file access") }
        if (!(access && Prefs.realtime(c))) { score -= 20; tips.add("Turn on live protection") }
        val listener = NotificationManagerCompat.getEnabledListenerPackages(c).contains(c.packageName)
        if (!Prefs.messageGuard(c) || !listener) { score -= 10; tips.add("Turn on the WhatsApp danger alarm") }
        if (!Prefs.cloudEnabled(c)) { score -= 10; tips.add("Turn on cloud updates") }
        val km = c.getSystemService(KeyguardManager::class.java)
        if (km != null && !km.isDeviceSecure) { score -= 10; tips.add("Set a screen lock") }
        val issues = Prefs.spyIssues(c)
        when {
            issues < 0 -> { score -= 5; tips.add("Run the spying check") }
            issues > 0 -> { score -= minOf(40, issues * 10); tips.add("Fix $issues problem(s) in the spying check") }
        }
        return Result(score.coerceIn(0, 100), tips)
    }
}
