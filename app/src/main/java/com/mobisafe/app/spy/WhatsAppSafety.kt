package com.mobisafe.app.spy

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationManagerCompat
import com.mobisafe.app.cloud.RuleBook
import com.mobisafe.app.model.Severity
import com.mobisafe.app.util.HistoryLog
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Storage

/** Quick yes/no checks behind the dashboard's "WhatsApp safe?" card. */
object WhatsAppSafety {
    data class Check(val ok: Boolean, val text: String)
    data class Result(val installed: Boolean, val safe: Boolean, val checks: List<Check>)

    private val OFFICIAL = listOf("com.whatsapp", "com.whatsapp.w4b")

    @Suppress("DEPRECATION")
    fun check(c: Context): Result {
        val pm = c.packageManager
        val wa = OFFICIAL.firstOrNull { try { pm.getApplicationInfo(it, 0); true } catch (e: PackageManager.NameNotFoundException) { false } }
        val checks = mutableListOf<Check>()
        if (wa != null) {
            val ai = pm.getApplicationInfo(wa, 0)
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(wa).installingPackageName else pm.getInstallerPackageName(wa)
            } catch (e: Exception) { null }
            val genuine = system || installer in RuleBook.get().trustedStores
            checks.add(Check(genuine, if (genuine) "Genuine WhatsApp from the Play Store" else "WhatsApp was NOT installed from the Play Store"))
        }
        val modded = try {
            val apps = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            else pm.getInstalledApplications(0)
            apps.filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
                .any { (it.packageName.contains("whatsapp", true) && it.packageName !in OFFICIAL) || it.packageName in RuleBook.get().moddedWhatsApp }
        } catch (e: Exception) { false }
        checks.add(Check(!modded, if (modded) "A modded WhatsApp (GB/FM/Yo) is installed" else "No modded WhatsApp copies"))
        val live = Storage.hasAccess(c) && Prefs.realtime(c)
        checks.add(Check(live, if (live) "WhatsApp files checked live" else "Live file protection is off"))
        val alarm = Prefs.messageGuard(c) && NotificationManagerCompat.getEnabledListenerPackages(c).contains(c.packageName)
        checks.add(Check(alarm, if (alarm) "Messages checked for scams" else "Scam-message alarm is off"))
        val weekAgo = System.currentTimeMillis() - 7 * 24 * 60 * 60 * 1000L
        val recent = HistoryLog.all(c).count { it.time > weekAgo && it.severity.rank >= Severity.HIGH.rank }
        checks.add(Check(recent == 0, if (recent == 0) "No dangerous files or messages this week" else "$recent danger(s) caught this week — see history"))
        val safe = checks.all { it.ok }
        return Result(wa != null, safe, checks)
    }
}
