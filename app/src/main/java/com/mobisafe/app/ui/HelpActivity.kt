package com.mobisafe.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.mobisafe.app.databinding.ActivityHelpBinding
import com.mobisafe.app.util.CrashReporter

/** "I've been scammed / lost money" — the exact steps, with one-tap buttons. */
class HelpActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val b = ActivityHelpBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Emergency help"
        b.btnCall1930.setOnClickListener { open(Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930"))) }
        b.btnCybercrime.setOnClickListener { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in"))) }
        b.btnChakshu.setOnClickListener { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://sancharsaathi.gov.in"))) }
        b.btnWhatsApp.setOnClickListener {
            val wa = packageManager.getLaunchIntentForPackage("com.whatsapp") ?: packageManager.getLaunchIntentForPackage("com.whatsapp.w4b")
            if (wa != null) open(wa) else Toast.makeText(this, "WhatsApp not found", Toast.LENGTH_SHORT).show()
        }
        b.btnSpyCheck.setOnClickListener { startActivity(Intent(this, SpyCheckActivity::class.java)) }
        b.btnReport.setOnClickListener { open(CrashReporter.shareIntent(this)) }
    }

    private fun open(i: Intent) {
        try { startActivity(i) } catch (e: Exception) { Toast.makeText(this, "Couldn't open that on this phone", Toast.LENGTH_SHORT).show() }
    }
}
