package com.mobisafe.app.ui

import android.content.Intent
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.mobisafe.app.alert.MessageAnalyzer
import com.mobisafe.app.cloud.CloudClient
import com.mobisafe.app.databinding.ActivityLinkCheckBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.util.HistoryLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Check a link or a whole message before you tap it.
 * Paste it here, or in WhatsApp long-press the message › Share › "Check link with Mobisafe".
 */
class LinkCheckActivity : AppCompatActivity() {

    private lateinit var b: ActivityLinkCheckBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityLinkCheckBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Check a link or message"
        b.btnCheck.setOnClickListener { check() }
        b.cardResult.visibility = View.GONE
        val shared = intent.getStringExtra(Intent.EXTRA_TEXT)
        if (!shared.isNullOrBlank()) {
            b.editText.setText(shared)
            check()
        }
    }

    private fun check() {
        val text = b.editText.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) {
            b.editText.error = "Paste a link or message first"
            return
        }
        b.progress.isVisible = true
        b.btnCheck.isEnabled = false
        lifecycleScope.launch {
            val (sev, reasons) = withContext(Dispatchers.IO) {
                val local = MessageAnalyzer.analyze(text)
                val reasons = (local?.reasons ?: emptyList()).toMutableList()
                var sev = local?.severity
                val links = MessageAnalyzer.links(text)
                val cloud = CloudClient.checkUrls(applicationContext, links).values.filter { it.malicious }
                if (cloud.isNotEmpty()) {
                    reasons.addAll(0, cloud.flatMap { it.reasons })
                    sev = Severity.CRITICAL
                }
                (sev to reasons.distinct())
            }
            b.progress.isVisible = false
            b.btnCheck.isEnabled = true
            show(sev, reasons, text)
        }
    }

    private fun show(sev: Severity?, reasons: List<String>, text: String) {
        b.cardResult.visibility = View.VISIBLE
        val links = MessageAnalyzer.links(text)
        when {
            sev == null -> {
                b.txtVerdict.text = "✓ No danger found"
                b.txtVerdict.setTextColor(0xFF1B7F4B.toInt())
                b.txtReasons.text = (if (links.isEmpty()) "No links found in this text.\n\n" else "Checked: ${links.joinToString()}\n\n") +
                    "No checker can promise a link is 100% safe. Never enter OTP, UPI PIN, card details or passwords on a page you opened from a message."
            }
            sev.rank >= Severity.HIGH.rank -> {
                b.txtVerdict.text = "⚠ DANGEROUS — don't open it"
                b.txtVerdict.setTextColor(Severity.CRITICAL.color)
                b.txtReasons.text = reasons.joinToString("\n") { "• $it" } +
                    "\n\nDelete the message, block the sender in WhatsApp (⋮ › More › Block/Report), and never share OTP or UPI PIN."
                HistoryLog.add(this, "Dangerous link/message checked", reasons.firstOrNull() ?: text.take(120), sev)
            }
            else -> {
                b.txtVerdict.text = "Suspicious — be careful"
                b.txtVerdict.setTextColor(Severity.MEDIUM.color)
                b.txtReasons.text = reasons.joinToString("\n") { "• $it" } +
                    "\n\nOnly open it if you know and trust the sender, and confirm by calling them."
            }
        }
    }
}
