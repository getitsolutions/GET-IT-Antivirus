package com.mobisafe.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.core.app.NotificationManagerCompat
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.Quarantine
import java.io.File

/** Handles the Quarantine / Delete buttons on threat notifications. */
class ThreatActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val path = intent.getStringExtra(EXTRA_PATH) ?: return
        val id = intent.getIntExtra(EXTRA_NOTIF, 0)
        val app = context.applicationContext
        val pending = goAsync()
        Thread {
            try {
                val f = File(path)
                val msg = when (intent.action) {
                    ACTION_DELETE -> if (f.delete()) "Deleted ${f.name}" else "Couldn't delete ${f.name}"
                    ACTION_QUARANTINE -> {
                        val sev = try { Severity.valueOf(intent.getStringExtra(EXTRA_SEVERITY) ?: "HIGH") } catch (e: Exception) { Severity.HIGH }
                        if (Quarantine.add(app, f, intent.getStringExtra(EXTRA_REASON) ?: "", sev)) "Moved ${f.name} to quarantine"
                        else "Couldn't quarantine ${f.name}"
                    }
                    else -> null
                }
                NotificationManagerCompat.from(app).cancel(id)
                if (msg != null) Handler(Looper.getMainLooper()).post { Toast.makeText(app, msg, Toast.LENGTH_SHORT).show() }
            } finally {
                pending.finish()
            }
        }.start()
    }

    companion object {
        const val ACTION_DELETE = "com.mobisafe.app.DELETE"
        const val ACTION_QUARANTINE = "com.mobisafe.app.QUARANTINE"
        const val EXTRA_PATH = "path"
        const val EXTRA_NOTIF = "notif"
        const val EXTRA_REASON = "reason"
        const val EXTRA_SEVERITY = "severity"
    }
}
