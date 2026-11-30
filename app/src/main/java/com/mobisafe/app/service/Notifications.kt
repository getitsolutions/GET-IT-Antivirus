package com.mobisafe.app.service

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.mobisafe.app.R
import com.mobisafe.app.model.Finding
import com.mobisafe.app.ui.MainActivity
import com.mobisafe.app.ui.QuarantineActivity

object Notifications {
    const val CH_SERVICE = "protection"
    const val CH_ALERTS = "alerts"
    const val CH_ALARM = "alarm"
    const val FG_ID = 1001
    private const val FLAGS = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT

    fun createChannels(c: Context) {
        val nm = c.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(CH_SERVICE, "Real-time protection", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Shown while Mobisafe watches WhatsApp and downloads"
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_ALERTS, "Threat alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Dangerous files found or blocked"
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_ALARM, "Danger alarm (WhatsApp)", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Red pop-up for harmful WhatsApp messages and files. Mobisafe plays its own siren."
                setSound(null, null)
                enableVibration(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setBypassDnd(true)
            }
        )
    }

    private fun openApp(c: Context, cls: Class<*>, req: Int) =
        PendingIntent.getActivity(c, req, Intent(c, cls).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), FLAGS)

    fun foreground(c: Context, status: String = "Scanning WhatsApp files and apps all the time"): Notification =
        NotificationCompat.Builder(c, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Mobisafe is protecting this phone")
            .setContentText(status)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .setContentIntent(openApp(c, com.mobisafe.app.ui.DashboardActivity::class.java, 1))
            .build()

    fun threat(c: Context, f: Finding) {
        val path = f.filePath ?: return
        val id = path.hashCode()
        fun action(act: String, req: Int) = PendingIntent.getBroadcast(
            c, req,
            Intent(c, ThreatActionReceiver::class.java).setAction(act)
                .putExtra(ThreatActionReceiver.EXTRA_PATH, path)
                .putExtra(ThreatActionReceiver.EXTRA_NOTIF, id)
                .putExtra(ThreatActionReceiver.EXTRA_REASON, f.detail)
                .putExtra(ThreatActionReceiver.EXTRA_SEVERITY, f.severity.name),
            FLAGS
        )
        com.mobisafe.app.util.HistoryLog.add(c, "Risky file found: ${f.title}", f.detail, f.severity)
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("${f.severity.label} risk: ${f.title}")
            .setContentText(f.detail.lineSequence().firstOrNull()?.removePrefix("• ") ?: "")
            .setStyle(NotificationCompat.BigTextStyle().bigText(f.detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(openApp(c, com.mobisafe.app.ui.DashboardActivity::class.java, 2))
            .addAction(0, "Quarantine", action(ThreatActionReceiver.ACTION_QUARANTINE, id * 2))
            .addAction(0, "Delete", action(ThreatActionReceiver.ACTION_DELETE, id * 2 + 1))
            .setAutoCancel(true)
            .build()
        post(c, id, n)
    }

    fun blocked(c: Context, f: Finding) {
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Blocked: ${f.title}")
            .setContentText("Dangerous file moved to quarantine")
            .setStyle(NotificationCompat.BigTextStyle().bigText("Moved to quarantine so it can't be opened.\n\n" + f.detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(openApp(c, QuarantineActivity::class.java, 3))
            .setAutoCancel(true)
            .build()
        post(c, (f.filePath ?: f.title).hashCode(), n)
    }

    fun updateForeground(c: Context, status: String) {
        post(c, FG_ID, foreground(c, status))
    }

    fun updateAvailable(c: Context, version: String) {
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Mobisafe update available")
            .setContentText("Version $version is ready. Tap to update.")
            .setContentIntent(openApp(c, com.mobisafe.app.ui.DashboardActivity::class.java, 5))
            .setAutoCancel(true)
            .build()
        post(c, 2002, n)
    }

    fun openWifi(c: Context) {
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Open Wi-Fi — avoid banking now")
            .setContentText("This Wi-Fi has no password. Don't use bank or UPI apps on it.")
            .setStyle(NotificationCompat.BigTextStyle().bigText(
                "This Wi-Fi has no password, so other people on it may be able to watch or redirect your traffic. " +
                    "Use mobile data for bank, UPI and shopping apps until you're on a trusted Wi-Fi."))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        com.mobisafe.app.util.HistoryLog.add(c, "Joined an open Wi-Fi", "No password — warned to avoid banking on it.", com.mobisafe.app.model.Severity.LOW)
        post(c, 2003, n)
    }

    fun weeklyReport(c: Context, text: String) {
        val n = NotificationCompat.Builder(c, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Your weekly Mobisafe report")
            .setContentText(text.lineSequence().first())
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openApp(c, com.mobisafe.app.ui.DashboardActivity::class.java, 6))
            .setAutoCancel(true)
            .build()
        post(c, 2004, n)
    }

    fun summary(c: Context, title: String, text: String) {
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openApp(c, com.mobisafe.app.ui.DashboardActivity::class.java, 4))
            .setAutoCancel(true)
            .build()
        post(c, title.hashCode(), n)
    }

    fun suspiciousMessage(c: Context, source: String, text: String, reasons: List<String>) {
        com.mobisafe.app.util.HistoryLog.add(c, "Suspicious WhatsApp message from $source",
            "\"" + text.take(150) + "\"\n" + reasons.joinToString("\n") { "• $it" }, com.mobisafe.app.model.Severity.MEDIUM)
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Suspicious WhatsApp message from $source")
            .setContentText(reasons.firstOrNull() ?: "Be careful")
            .setStyle(NotificationCompat.BigTextStyle().bigText(reasons.joinToString("\n") { "• $it" } + "\n\n\"" + text.take(200) + "\""))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        post(c, (source + text).hashCode(), n)
    }

    @SuppressLint("MissingPermission")
    private fun post(c: Context, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(c, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        try {
            NotificationManagerCompat.from(c).notify(id, n)
        } catch (e: SecurityException) { }
    }
}
