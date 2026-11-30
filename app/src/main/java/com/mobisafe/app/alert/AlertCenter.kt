package com.mobisafe.app.alert

import android.Manifest
import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.mobisafe.app.R
import com.mobisafe.app.model.Severity
import com.mobisafe.app.service.Notifications
import com.mobisafe.app.ui.AlertActivity

/** Raises the red pop-up warning screen + siren. */
object AlertCenter {

    const val KIND_MESSAGE = "message"
    const val KIND_FILE = "file"
    const val KIND_APP = "app"

    fun raise(
        c: Context,
        kind: String,
        title: String,
        source: String,
        reasons: List<String>,
        severity: Severity,
        filePath: String? = null,
        removed: Boolean = false,
        packageName: String? = null
    ) {
        val app = c.applicationContext
        val id = (kind + title + source).hashCode()
        val intent = Intent(app, AlertActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            .putExtra(AlertActivity.EXTRA_KIND, kind)
            .putExtra(AlertActivity.EXTRA_TITLE, title)
            .putExtra(AlertActivity.EXTRA_SOURCE, source)
            .putExtra(AlertActivity.EXTRA_REASONS, reasons.joinToString("\n") { "• $it" })
            .putExtra(AlertActivity.EXTRA_SEVERITY, severity.name)
            .putExtra(AlertActivity.EXTRA_PATH, filePath)
            .putExtra(AlertActivity.EXTRA_REMOVED, removed)
            .putExtra(AlertActivity.EXTRA_NOTIF, id)
            .putExtra(AlertActivity.EXTRA_PACKAGE, packageName)
        val pi = PendingIntent.getActivity(app, id, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

        val headline = when {
            kind == KIND_MESSAGE -> "Dangerous WhatsApp message from $source"
            kind == KIND_APP -> "Danger found: $title"
            removed -> "Dangerous file blocked and removed"
            else -> "Dangerous file received"
        }

        val n = NotificationCompat.Builder(app, Notifications.CH_ALARM)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("⚠ $headline")
            .setContentText(reasons.firstOrNull() ?: title)
            .setStyle(NotificationCompat.BigTextStyle().bigText(title + "\n\n" + reasons.joinToString("\n") { "• $it" }))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setFullScreenIntent(pi, true)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        post(app, id, n)
        Alarm.start(app, when {
            kind == KIND_MESSAGE -> Alarm.Speech.MESSAGE
            kind == KIND_APP -> Alarm.Speech.APP
            removed -> Alarm.Speech.FILE_REMOVED
            else -> Alarm.Speech.FILE
        })
        com.mobisafe.app.util.HistoryLog.add(app, headline, (if (kind == KIND_MESSAGE) "\"" + title.take(150) + "\"\n" else title + "\n") +
            reasons.take(3).joinToString("\n") { "• $it" }, severity)
        com.mobisafe.app.cloud.Stats.add(app, when (kind) {
            KIND_MESSAGE -> com.mobisafe.app.cloud.Stats.MESSAGE_ALARM
            KIND_APP -> com.mobisafe.app.cloud.Stats.APP_ALARM
            else -> com.mobisafe.app.cloud.Stats.FILE_BLOCKED
        })
    }

    @SuppressLint("MissingPermission")
    private fun post(c: Context, id: Int, n: android.app.Notification) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(c, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        try {
            NotificationManagerCompat.from(c).notify(id, n)
        } catch (e: SecurityException) { }
    }
}
