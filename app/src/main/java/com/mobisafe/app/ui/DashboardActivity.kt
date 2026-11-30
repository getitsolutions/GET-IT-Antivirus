package com.mobisafe.app.ui

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.format.DateUtils
import android.view.LayoutInflater
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.mobisafe.app.R
import com.mobisafe.app.databinding.ActivityDashboardBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.spy.WhatsAppSafety
import com.mobisafe.app.util.DeviceStats
import com.mobisafe.app.util.HistoryLog
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Score
import com.mobisafe.app.util.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Live dashboard: security score, live scanning, RAM, storage and "Is WhatsApp safe?" — refreshes every 2 seconds. */
class DashboardActivity : AppCompatActivity() {

    private lateinit var b: ActivityDashboardBinding
    private val handler = Handler(Looper.getMainLooper())
    private var blink = false
    private var waSizeLoaded = false

    private val tick = object : Runnable {
        override fun run() {
            refreshLive()
            handler.postDelayed(this, 2_000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityDashboardBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = getString(R.string.app_name)

        b.btnScanWhatsApp.setOnClickListener { scan(ScanActivity.MODE_WHATSAPP) }
        b.btnScanFull.setOnClickListener { scan(ScanActivity.MODE_FULL) }
        b.btnSpy.setOnClickListener { startActivity(Intent(this, SpyCheckActivity::class.java)) }
        b.btnLink.setOnClickListener { startActivity(Intent(this, LinkCheckActivity::class.java)) }
        b.btnHelp.setOnClickListener { startActivity(Intent(this, HelpActivity::class.java)) }
        b.btnHistory.setOnClickListener { startActivity(Intent(this, HistoryActivity::class.java)) }
        b.btnSettings.setOnClickListener { startActivity(Intent(this, MainActivity::class.java)) }
        b.btnClean.setOnClickListener { startActivity(Intent(this, CleanerActivity::class.java)) }
        b.btnUpdateNow.setOnClickListener {
            startActivity(Intent(this, MainActivity::class.java).putExtra(MainActivity.EXTRA_INSTALL_UPDATE, true))
        }
        b.btnSetup.setOnClickListener { startActivity(Intent(this, MainActivity::class.java)) }
        b.cardLive.setOnClickListener { startActivity(Intent(this, MainActivity::class.java)) }
        b.cardWhatsApp.setOnClickListener { startActivity(Intent(this, SpyCheckActivity::class.java)) }
    }

    override fun onResume() {
        super.onResume()
        refreshSlow()
        handler.post(tick)
    }

    override fun onPause() {
        handler.removeCallbacks(tick)
        super.onPause()
    }

    private fun scan(mode: String) {
        if (!Storage.hasAccess(this)) {
            startActivity(Intent(this, MainActivity::class.java))
            return
        }
        startActivity(Intent(this, ScanActivity::class.java).putExtra(ScanActivity.EXTRA_MODE, mode))
    }

    private fun color(sev: Severity) = sev.color
    private val green get() = ContextCompat.getColor(this, R.color.brand)

    /** Every 2 seconds: live scanning, RAM, storage. */
    private fun refreshLive() {
        val live = Storage.hasAccess(this) && Prefs.realtime(this)
        blink = !blink
        b.dotLive.setTextColor(if (!live) Severity.CRITICAL.color else if (blink) green else 0x551B7F4B)
        b.txtLiveTitle.text = if (live) "LIVE SCANNING ON" else "LIVE SCANNING OFF"
        b.txtLiveTitle.setTextColor(if (live) green else Severity.CRITICAL.color)
        val status = Prefs.liveStatus(this)
        val ago = Prefs.liveStatusMs(this).takeIf { it > 0 }?.let {
            DateUtils.getRelativeTimeSpanString(it, System.currentTimeMillis(), DateUtils.SECOND_IN_MILLIS).toString()
        }
        b.txtLiveDetail.text = if (!live) "Tap to turn on live protection." else
            "${"%,d".format(Prefs.liveChecked(this))} files checked live\n" +
                (status?.let { "$it${ago?.let { a -> " · $a" } ?: ""}" } ?: "Starting…")

        val ram = DeviceStats.ram(this)
        b.txtRam.text = "${ram.percent}%"
        b.txtRamDetail.text = "${DeviceStats.human(ram.used)} of ${DeviceStats.human(ram.total)}" +
            if (DeviceStats.lowMemory(this)) "\nPhone is low on memory" else ""
        b.progressRam.setProgressCompat(ram.percent, true)
        b.progressRam.setIndicatorColor(if (ram.percent >= 90) Severity.CRITICAL.color else if (ram.percent >= 75) Severity.MEDIUM.color else green)

        val st = DeviceStats.storage()
        b.txtStorage.text = "${st.percent}%"
        b.txtStorageDetail.text = "${DeviceStats.human(st.used)} of ${DeviceStats.human(st.total)} used" +
            (b.txtStorageDetail.tag as? String ?: "")
        b.progressStorage.setProgressCompat(st.percent, true)
        b.progressStorage.setIndicatorColor(if (st.percent >= 90) Severity.CRITICAL.color else if (st.percent >= 75) Severity.MEDIUM.color else green)
    }

    /** On open: score, WhatsApp safety, threat counts, WhatsApp media size. */
    private fun refreshSlow() {
        showUpdate()
        if (com.mobisafe.app.cloud.UpdateManager.isDue(this)) lifecycleScope.launch {
            withContext(Dispatchers.IO) { com.mobisafe.app.cloud.UpdateManager.check(applicationContext) }
            showUpdate()
        }
        val s = Score.compute(this)
        b.progressScore.setProgressCompat(s.score, true)
        b.progressScore.setIndicatorColor(if (s.score >= 85) green else if (s.score >= 60) Severity.MEDIUM.color else Severity.CRITICAL.color)
        b.txtScore.text = s.score.toString()
        b.txtScoreLabel.text = when {
            s.score >= 85 -> "Your phone is well protected"
            s.score >= 60 -> "Good — a few things to fix"
            else -> "Your mobile is not safe"
        }
        b.txtScoreTips.text = if (s.tips.isEmpty()) "Everything is switched on. ✓" else s.tips.take(3).joinToString("\n") { "• $it" }
        b.btnSetup.isVisible = s.tips.isNotEmpty()

        val events = HistoryLog.all(this)
        val now = System.currentTimeMillis()
        val day = events.count { now - it.time < DateUtils.DAY_IN_MILLIS && it.severity.rank >= Severity.HIGH.rank }
        val week = events.count { now - it.time < 7 * DateUtils.DAY_IN_MILLIS && it.severity.rank >= Severity.HIGH.rank }
        b.txtThreatsToday.text = day.toString()
        b.txtThreatsWeek.text = week.toString()
        b.txtThreatsTotal.text = events.count { it.severity.rank >= Severity.HIGH.rank }.toString()

        lifecycleScope.launch {
            val wa = withContext(Dispatchers.IO) { WhatsAppSafety.check(applicationContext) }
            showWhatsApp(wa)
            if (!waSizeLoaded && Storage.hasAccess(this@DashboardActivity)) {
                val bytes = withContext(Dispatchers.IO) { DeviceStats.whatsappMediaBytes() }
                waSizeLoaded = true
                b.txtStorageDetail.tag = "\nWhatsApp media: ${DeviceStats.human(bytes)}"
                refreshLive()
            }
        }
    }

    private fun showUpdate() {
        val u = com.mobisafe.app.cloud.UpdateManager.available(this)
        b.cardUpdate.isVisible = u != null
        if (u != null) b.txtUpdate.text = "New Mobisafe ${u.versionName} available"
    }

    private fun showWhatsApp(r: WhatsAppSafety.Result) {
        if (!r.installed) {
            b.txtWaVerdict.text = "WhatsApp not installed"
            b.txtWaVerdict.setTextColor(Severity.INFO.color)
        } else {
            b.txtWaVerdict.text = if (r.safe) "WhatsApp is SAFE ✓" else "WhatsApp needs attention"
            b.txtWaVerdict.setTextColor(if (r.safe) green else Severity.CRITICAL.color)
        }
        b.listWaChecks.removeAllViews()
        val inflater = LayoutInflater.from(this)
        for (c in r.checks) {
            val tv = inflater.inflate(R.layout.item_check, b.listWaChecks, false) as TextView
            tv.text = (if (c.ok) "✓  " else "✗  ") + c.text
            tv.setTextColor(if (c.ok) green else Severity.CRITICAL.color)
            b.listWaChecks.addView(tv)
        }
    }
}
