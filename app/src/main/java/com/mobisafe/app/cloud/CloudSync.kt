package com.mobisafe.app.cloud

import android.content.Context
import android.util.Log
import com.mobisafe.app.BuildConfig
import com.mobisafe.app.scanner.SignatureDb
import org.json.JSONObject
import java.io.File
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
        if (!Prefs.cloudEnabled(c)) return "Cloud updates are off"
        val feedMsg = try { syncFeed(c) } catch (e: Exception) { Log.w(TAG, "feed failed", e); null }
        val workerMsg = if (CloudClient.enabled(c)) try { syncWorker(c) } catch (e: Exception) { Log.w(TAG, "worker failed", e); null } else null
        if (feedMsg == null && workerMsg == null) return failed(c, "Couldn't download updates — check the internet connection. Will retry automatically.")
        val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date())
        val msg = "Updated $time\n" + listOfNotNull(feedMsg, workerMsg).joinToString("\n")
        Prefs.setCloudStatus(c, msg)
        Prefs.setLastCloudSyncMs(c, System.currentTimeMillis())
        return msg
    }

    /**
     * The Mobisafe threat feed: published by GitHub every 6 hours on the repo's "threat-feed" branch.
     * Only files whose version changed are downloaded.
     */
    private fun syncFeed(c: Context): String? {
        val repo = BuildConfig.UPDATE_REPO.ifBlank { return null }
        val base = "https://raw.githubusercontent.com/$repo/threat-feed/"
        val meta = JSONObject(Http.getText(base + "meta.json") ?: return null)

        if (!CloudClient.enabled(c)) { // a private Mobisafe Cloud, when set up, provides the rules instead
            val rv = meta.optLong("rulesVersion").toString()
            if (rv != Prefs.feedVersion(c, "rules")) {
                Http.getText(base + "rules.json")?.let {
                    RuleBook.applyCloud(c, JSONObject(it))
                    Prefs.setFeedVersion(c, "rules", rv)
                }
            }
        }
        val sv = meta.optString("signaturesVersion")
        if (sv.isNotBlank() && sv != Prefs.feedVersion(c, "signatures")) {
            if (Http.download(base + "signatures.txt", File(c.filesDir, SignatureDb.FEED_FILE))) {
                SignatureDb.reload()
                Prefs.setFeedVersion(c, "signatures", sv)
            }
        }
        val hv = meta.optString("hostsVersion")
        if (hv.isNotBlank() && hv != Prefs.feedVersion(c, "hosts")) {
            if (Http.download(base + "bad_hosts.txt", BadHosts.file(c))) {
                BadHosts.reload()
                Prefs.setFeedVersion(c, "hosts", hv)
            }
        }
        return "Threat feed: ${meta.optInt("signatures")} malware signatures, ${meta.optInt("badHosts")} dangerous websites, " +
            "${RuleBook.get().phrases.sumOf { it.second.size }} scam phrases"
    }

    /** Your own Mobisafe Cloud (Cloudflare), if its address is set: rules, extra signatures, counters. */
    private fun syncWorker(c: Context): String? {
        var newSigs = 0
        var rulesUpdated = false
        val rules = CloudClient.get(c, "/v1/rules?v=${Prefs.rulesVersion(c)}") ?: return null
        if (!rules.optBoolean("unchanged")) {
            RuleBook.applyCloud(c, rules)
            Prefs.setRulesVersion(c, rules.optLong("version"))
            rulesUpdated = true
        }
        var cursor = Prefs.signatureCursor(c)
        for (page in 0 until 10) {
            val res = CloudClient.get(c, "/v1/signatures?since=$cursor", 30_000) ?: break
            val arr = res.optJSONArray("hashes") ?: break
            newSigs += SignatureDb.addCloud(c, (0 until arr.length()).map { arr.optString(it) })
            cursor = res.optLong("next", cursor)
            Prefs.setSignatureCursor(c, cursor)
            if (!res.optBoolean("more")) break
        }
        Stats.flush(c)
        return "Mobisafe Cloud: $newSigs new signatures" + if (rulesUpdated) ", new rules" else ""
    }

    private fun failed(c: Context, msg: String): String {
        Prefs.setCloudStatus(c, msg)
        return msg
    }
}
