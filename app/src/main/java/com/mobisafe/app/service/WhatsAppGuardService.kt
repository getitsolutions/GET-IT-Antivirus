package com.mobisafe.app.service

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import com.mobisafe.app.alert.AlertCenter
import com.mobisafe.app.cloud.CloudClient
import com.mobisafe.app.cloud.Stats
import java.util.concurrent.Executors
import com.mobisafe.app.alert.MessageAnalyzer
import com.mobisafe.app.model.Severity
import com.mobisafe.app.util.Prefs

/**
 * Reads the preview of each new WhatsApp message (from its notification) and checks it on the phone.
 * Harmful → siren + red pop-up. Nothing is stored or sent anywhere.
 */
class WhatsAppGuardService : NotificationListenerService() {

    private val seen = LinkedHashMap<Int, Long>()
    private val worker = Executors.newSingleThreadExecutor()

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        // Checking can include a cloud link lookup, so never do it on the main thread.
        worker.execute { process(sbn) }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun process(sbn: StatusBarNotification) {
        try {
            if (sbn.packageName !in WHATSAPP) return
            if (!Prefs.messageGuard(this)) return
            val n = sbn.notification ?: return
            if ((n.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

            val chat = n.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: "WhatsApp"
            val messages = mutableListOf<Pair<String, String>>() // sender, text

            val style = NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(n)
            if (style != null && style.messages.isNotEmpty()) {
                style.messages.takeLast(3).forEach { m ->
                    val text = m.text?.toString() ?: return@forEach
                    val sender = m.person?.name?.toString() ?: chat
                    messages.add(sender to text)
                }
            } else {
                val text = (n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT)
                    ?: n.extras.getCharSequence(Notification.EXTRA_TEXT))?.toString()
                if (text != null) messages.add(chat to text)
            }

            for ((sender, text) in messages) {
                val key = (sbn.packageName + sender + text).hashCode()
                if (!firstTime(key)) continue
                var result = MessageAnalyzer.analyze(text)
                // Ask Mobisafe Cloud about links the local rules didn't already flag as dangerous
                if (result == null || result.severity.rank < Severity.HIGH.rank) {
                    val links = MessageAnalyzer.links(text)
                    val bad = CloudClient.checkUrls(this, links).values.filter { it.malicious }
                    if (bad.isNotEmpty()) {
                        val reasons = bad.flatMap { it.reasons } + (result?.reasons ?: emptyList())
                        result = MessageAnalyzer.Result(Severity.CRITICAL, reasons.distinct())
                        Stats.add(this, Stats.LINK_ALARM)
                    }
                }
                if (result == null) continue
                val source = if (style?.isGroupConversation == true) "$sender in $chat" else sender
                if (result.severity.rank >= Severity.HIGH.rank) {
                    AlertCenter.raise(this, AlertCenter.KIND_MESSAGE, text.take(300), source, result.reasons, result.severity)
                } else {
                    Notifications.suspiciousMessage(this, source, text, result.reasons)
                }
            }
        } catch (e: Exception) {
            Log.w("MobisafeGuard", "message check failed", e)
        }
    }

    private fun firstTime(key: Int): Boolean {
        synchronized(seen) {
            if (seen.containsKey(key)) return false
            seen[key] = System.currentTimeMillis()
            if (seen.size > 300) seen.remove(seen.keys.first())
            return true
        }
    }

    companion object {
        val WHATSAPP = setOf("com.whatsapp", "com.whatsapp.w4b")
    }
}
