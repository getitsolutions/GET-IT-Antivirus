package com.mobisafe.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Storage

/** Restarts real-time protection after the phone restarts. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (Prefs.realtime(context) && Storage.hasAccess(context)) {
            try {
                ContextCompat.startForegroundService(context, Intent(context, ProtectionService::class.java))
            } catch (e: Exception) { }
        }
    }
}
