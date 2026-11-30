package com.mobisafe.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationManagerCompat
import androidx.core.view.isVisible
import com.mobisafe.app.alert.AlertCenter
import com.mobisafe.app.alert.Alarm
import com.mobisafe.app.databinding.ActivityAlertBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.Quarantine
import java.io.File

/** Full-screen red warning shown with the siren — also over the lock screen. */
class AlertActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_KIND = "kind"
        const val EXTRA_TITLE = "title"
        const val EXTRA_SOURCE = "source"
        const val EXTRA_REASONS = "reasons"
        const val EXTRA_SEVERITY = "severity"
        const val EXTRA_PATH = "path"
        const val EXTRA_REMOVED = "removed"
        const val EXTRA_NOTIF = "notif"
        const val EXTRA_PACKAGE = "package"
    }

    private lateinit var b: ActivityAlertBinding

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            window.addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON)
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        b = ActivityAlertBinding.inflate(layoutInflater)
        setContentView(b.root)
        show(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        show(intent)
    }

    private fun show(i: Intent) {
        val kind = i.getStringExtra(EXTRA_KIND) ?: AlertCenter.KIND_MESSAGE
        val title = i.getStringExtra(EXTRA_TITLE) ?: ""
        val source = i.getStringExtra(EXTRA_SOURCE) ?: "WhatsApp"
        val reasons = i.getStringExtra(EXTRA_REASONS) ?: ""
        val sev = try { Severity.valueOf(i.getStringExtra(EXTRA_SEVERITY) ?: "HIGH") } catch (e: Exception) { Severity.HIGH }
        val path = i.getStringExtra(EXTRA_PATH)
        var removed = i.getBooleanExtra(EXTRA_REMOVED, false)
        NotificationManagerCompat.from(this).cancel(i.getIntExtra(EXTRA_NOTIF, 0))

        b.txtLevel.text = "${sev.label} DANGER"
        if (kind == AlertCenter.KIND_MESSAGE) {
            b.txtHeadline.text = "Harmful WhatsApp message"
            b.txtFrom.text = "From: $source"
            b.txtContent.text = "“$title”"
            b.txtAdvice.text = "Don't tap any link, don't install any app, and never share OTP, UPI PIN or the WhatsApp 6-digit code.\n\n" +
                "In WhatsApp: open this chat › ⋮ › More › Report (and Block if it's a stranger). Then delete the message.\n\n" +
                "If money is lost: call 1930 or visit cybercrime.gov.in."
        } else if (kind == AlertCenter.KIND_APP) {
            b.txtHeadline.text = "Dangerous app or setting found"
            b.txtFrom.text = "Found in: $source"
            b.txtContent.text = title
            b.txtAdvice.text = "This can let someone watch your screen, read WhatsApp messages or OTPs, or steal bank details. " +
                "Tap Uninstall now (or fix the setting), then open the full list to check everything is clear."
        } else {
            b.txtHeadline.text = if (removed) "Dangerous file BLOCKED and removed" else "Dangerous file received"
            b.txtFrom.text = "Received via: $source"
            b.txtContent.text = title
            b.txtAdvice.text = if (removed)
                "Mobisafe removed this file the moment it arrived, so it can't be opened or installed. Delete the message in WhatsApp and warn the sender — their phone may be hacked."
            else "Don't open or install it. Tap Delete now."
        }
        b.txtReasons.text = reasons

        b.btnDelete.isVisible = kind == AlertCenter.KIND_FILE && !removed && path != null
        b.btnQuarantine.isVisible = b.btnDelete.isVisible
        b.btnDelete.setOnClickListener {
            val ok = path?.let { File(it).delete() } ?: false
            Toast.makeText(this, if (ok) "File deleted" else "Couldn't delete", Toast.LENGTH_SHORT).show()
            if (ok) { removed = true; b.btnDelete.isVisible = false; b.btnQuarantine.isVisible = false }
        }
        b.btnQuarantine.setOnClickListener {
            val ok = path?.let { Quarantine.add(applicationContext, File(it), reasons, sev) } ?: false
            Toast.makeText(this, if (ok) "Moved to quarantine" else "Couldn't quarantine", Toast.LENGTH_SHORT).show()
            if (ok) { b.btnDelete.isVisible = false; b.btnQuarantine.isVisible = false }
        }
        val pkg = i.getStringExtra(EXTRA_PACKAGE)
        b.btnUninstall.isVisible = kind == AlertCenter.KIND_APP && pkg != null
        b.btnUninstall.setOnClickListener {
            Alarm.stop()
            try { startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))) } catch (e: Exception) { }
        }
        b.btnReview.isVisible = kind == AlertCenter.KIND_APP
        b.btnReview.setOnClickListener {
            Alarm.stop()
            startActivity(Intent(this, SpyCheckActivity::class.java))
            finish()
        }
        b.btnStopAlarm.setOnClickListener { Alarm.stop(); b.btnStopAlarm.isVisible = false }
        b.btnStopAlarm.isVisible = true
        b.btnOpenWhatsApp.setOnClickListener {
            Alarm.stop()
            val wa = packageManager.getLaunchIntentForPackage("com.whatsapp")
                ?: packageManager.getLaunchIntentForPackage("com.whatsapp.w4b")
            if (wa != null) startActivity(wa)
            finish()
        }
        b.btnClose.setOnClickListener { Alarm.stop(); finish() }
    }
}
