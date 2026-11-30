package com.mobisafe.app.cloud

import android.content.Context
import android.util.Log
import com.mobisafe.app.scanner.SignatureDb
import com.mobisafe.app.util.Prefs
import java.text.DateFormat
import java.util.Date

/** Downloads new virus signatures and detection rules from Mobisafe Cloud, and sends anonymous counters. */
object CloudSync {
    private const val TAG = "MobisafeCloud"
    private const val EVERY_MS = 3 * 60 * 60 * 1000L // every 3 hours

    fun isDue(c: Context) = System.currentTimeMillis() - Prefs.lastCloudSyncMs(c) > EVERY_MS

    /** Blocking. Returns a short status line for the app's Cloud card. */
    @Synchronized
    fun syncAll(c: Context): String {
        if (!CloudClient.enabled(c)) return "Mobisafe Cloud is off"
        var newSigs = 0
        var rulesUpdated = false
        try {
            // 1. Detection rules (scam phrases, fake bank sites, spy apps…)
            val rules = CloudClient.get(c, "/v1/rules?v=${Prefs.rulesVersion(c)}")
                ?: return failed(c, "Couldn't reach Mobisafe Cloud")
            if (!rules.optBoolean("unchanged")) {
                RuleBook.applyCloud(c, rules)
                Prefs.setRulesVersion(c, rules.optLong("version"))
                rulesUpdated = true
            }

            // 2. New virus signatures since last time (paged)
            var cursor = Prefs.signatureCursor(c)
            for (page in 0 until 10) {
                val res = CloudClient.get(c, "/v1/signatures?since=$cursor", 30_000) ?: break
                val arr = res.optJSONArray("hashes") ?: break
                val list = (0 until arr.length()).map { arr.optString(it) }
                newSigs += SignatureDb.addCloud(c, list)
                cursor = res.optLong("next", cursor)
                Prefs.setSignatureCursor(c, cursor)
                if (!res.optBoolean("more")) break
            }

            // 3. Anonymous counters
            Stats.flush(c)

            val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date())
            val msg = "Updated $time — $newSigs new virus signatures" + if (rulesUpdated) ", new detection rules" else ""
            Prefs.setCloudStatus(c, msg)
            Prefs.setLastCloudSyncMs(c, System.currentTimeMillis())
            return msg
        } catch (e: Exception) {
            Log.w(TAG, "sync failed", e)
            return failed(c, "Update failed: ${e.message}")
        }
    }

    private fun failed(c: Context, msg: String): String {
        Prefs.setCloudStatus(c, msg)
        return msg
    }
}
