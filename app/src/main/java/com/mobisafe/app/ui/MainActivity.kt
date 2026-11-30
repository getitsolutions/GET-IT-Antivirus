package com.mobisafe.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.app.NotificationManager
import android.os.PowerManager
import androidx.core.app.NotificationManagerCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.mobisafe.app.BuildConfig
import com.mobisafe.app.cloud.CloudClient
import com.mobisafe.app.cloud.CloudSync
import com.mobisafe.app.cloud.UpdateManager
import com.mobisafe.app.alert.AlertCenter
import com.mobisafe.app.alert.MessageAnalyzer
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.mobisafe.app.R
import com.mobisafe.app.databinding.ActivityMainBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.Quarantine
import com.mobisafe.app.scanner.SignatureDb
import com.mobisafe.app.service.ProtectionService
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_INSTALL_UPDATE = "install_update"
    }

    private lateinit var b: ActivityMainBinding

    private val legacyStorage = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { refresh() }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { enableRealtime() }
    private val notifPermissionOnly = registerForActivityResult(ActivityResultContracts.RequestPermission()) { refresh() }
    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            startActivity(Intent(this, ScanActivity::class.java).setData(uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
        }
    }
    private val pickSignatures = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) importSignatures(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)

        b.btnGrant.setOnClickListener { Storage.request(this, legacyStorage) }
        b.btnWhatsAppScan.setOnClickListener { startScan(ScanActivity.MODE_WHATSAPP) }
        b.btnQuickScan.setOnClickListener { startScan(ScanActivity.MODE_QUICK) }
        b.btnFullScan.setOnClickListener { startScan(ScanActivity.MODE_FULL) }
        b.btnScanFile.setOnClickListener { pickFile.launch(arrayOf("*/*")) }
        b.btnSpyCheck.setOnClickListener { startActivity(Intent(this, SpyCheckActivity::class.java)) }
        b.btnQuarantine.setOnClickListener { startActivity(Intent(this, QuarantineActivity::class.java)) }
        b.btnImportSigs.setOnClickListener { pickSignatures.launch(arrayOf("*/*")) }
        b.btnTestAlarm.setOnClickListener { testAlarm() }
        b.btnLinkCheck.setOnClickListener { startActivity(Intent(this, LinkCheckActivity::class.java)) }
        b.btnPrivacy.setOnClickListener { startActivity(Intent(this, PrivacyActivity::class.java)) }
        b.btnHistory.setOnClickListener { startActivity(Intent(this, HistoryActivity::class.java)) }
        b.btnHelp.setOnClickListener { startActivity(Intent(this, HelpActivity::class.java)) }
        b.btnCrashSend.setOnClickListener {
            startActivity(com.mobisafe.app.util.CrashReporter.shareIntent(this))
            com.mobisafe.app.util.CrashReporter.clear(this)
            b.cardCrash.isVisible = false
        }
        b.btnCrashDismiss.setOnClickListener { com.mobisafe.app.util.CrashReporter.clear(this); b.cardCrash.isVisible = false }
        b.editCloudUrl.setText(Prefs.cloudUrl(this).ifBlank { BuildConfig.CLOUD_URL })
        b.btnCloudSync.setOnClickListener { saveCloudUrl(); syncCloud(manual = true) }
        b.btnCheckUpdate.setOnClickListener { checkForUpdate(manual = true) }
        b.btnUpdate.setOnClickListener { installUpdate() }
        if (intent.getBooleanExtra(EXTRA_INSTALL_UPDATE, false)) {
            b.root.post { refresh(); installUpdate() }
        }
        b.btnBattery.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
            } catch (e: Exception) {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }
        b.btnFullScreen.setOnClickListener {
            if (Build.VERSION.SDK_INT >= 34) {
                try {
                    startActivity(Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.parse("package:$packageName")))
                } catch (e: Exception) {
                    startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
                }
            }
        }
    }

    private fun saveCloudUrl() {
        val typed = b.editCloudUrl.text?.toString()?.trim().orEmpty()
        Prefs.setCloudUrl(this, if (typed == BuildConfig.CLOUD_URL) "" else typed)
    }

    private fun syncCloud(manual: Boolean) {
        if (!Prefs.cloudEnabled(this)) {
            if (manual) Toast.makeText(this, "Turn on cloud updates first", Toast.LENGTH_LONG).show()
            return
        }
        b.txtCloudStatus.text = "Updating from Mobisafe Cloud…"
        lifecycleScope.launch {
            val msg = withContext(Dispatchers.IO) { CloudSync.syncAll(applicationContext) }
            b.txtCloudStatus.text = msg
            refresh()
        }
    }

    private fun checkForUpdate(manual: Boolean) {
        lifecycleScope.launch {
            val u = withContext(Dispatchers.IO) { UpdateManager.check(applicationContext) }
            if (manual && u == null) {
                Toast.makeText(this@MainActivity, "You have the latest Mobisafe (version ${BuildConfig.VERSION_CODE})", Toast.LENGTH_LONG).show()
            }
            refresh()
        }
    }

    private fun installUpdate() {
        val u = UpdateManager.available(this) ?: return
        b.btnUpdate.isEnabled = false
        b.progressUpdate.isVisible = true
        b.progressUpdate.isIndeterminate = false
        lifecycleScope.launch {
            val apk = withContext(Dispatchers.IO) {
                UpdateManager.download(applicationContext, u) { pct -> runOnUiThread { b.progressUpdate.setProgressCompat(pct, true) } }
            }
            b.btnUpdate.isEnabled = true
            b.progressUpdate.isVisible = false
            if (apk == null) {
                Toast.makeText(this@MainActivity, "Download failed or the file wasn't a genuine Mobisafe update", Toast.LENGTH_LONG).show()
            } else if (!UpdateManager.install(this@MainActivity, apk)) {
                Toast.makeText(this@MainActivity, "Allow Mobisafe to install updates, then tap Update now again", Toast.LENGTH_LONG).show()
            }
        }
    }

    /** Security score out of 100 with the most useful next steps. */
    private fun showScore(access: Boolean, realtime: Boolean) {
        var score = 100
        val tips = mutableListOf<String>()
        if (!access) { score -= 25; tips.add("Allow file access") }
        if (!realtime) { score -= 20; tips.add("Turn on live protection") }
        if (!Prefs.messageGuard(this) || !hasListenerAccess()) { score -= 10; tips.add("Turn on the WhatsApp danger alarm") }
        if (!Prefs.cloudEnabled(this)) { score -= 10; tips.add("Turn on cloud updates") }
        val km = getSystemService(android.app.KeyguardManager::class.java)
        if (km != null && !km.isDeviceSecure) { score -= 10; tips.add("Set a screen lock") }
        val issues = Prefs.spyIssues(this)
        when {
            issues < 0 -> { score -= 5; tips.add("Run the spying check") }
            issues > 0 -> { score -= minOf(40, issues * 10); tips.add("Fix $issues problem(s) in the spying check") }
        }
        score = score.coerceIn(0, 100)
        b.txtScore.text = "Security score: $score / 100"
        b.progressScore.setProgressCompat(score, false)
        b.progressScore.setIndicatorColor(
            when {
                score >= 85 -> ContextCompat.getColor(this, R.color.brand)
                score >= 60 -> Severity.MEDIUM.color
                else -> Severity.CRITICAL.color
            }
        )
        b.txtScoreTips.text = if (tips.isEmpty()) "Excellent — everything is switched on." else "To improve: " + tips.take(3).joinToString(" • ")
    }

    private fun hasListenerAccess() = NotificationManagerCompat.getEnabledListenerPackages(this).contains(packageName)

    private fun canFullScreen(): Boolean =
        Build.VERSION.SDK_INT < 34 || getSystemService(NotificationManager::class.java).canUseFullScreenIntent()

    private fun turnOnMessageGuard() {
        Prefs.setMessageGuard(this, true)
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermissionOnly.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (!hasListenerAccess()) {
            MaterialAlertDialogBuilder(this)
                .setTitle("Allow Mobisafe to check WhatsApp messages")
                .setMessage(
                    "On the next screen, turn ON \"Mobisafe\" under Notification access.\n\n" +
                        "Mobisafe reads only the preview of new WhatsApp messages, checks it on this phone, and never stores or sends it anywhere.\n\n" +
                        "If Android says \"Restricted setting\": go to Settings › Apps › Mobisafe › ⋮ (top right) › Allow restricted settings, then try again."
                )
                .setPositiveButton("Open settings") { _, _ ->
                    try {
                        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    } catch (e: Exception) {
                        startActivity(Intent(Settings.ACTION_SETTINGS))
                    }
                }
                .setNegativeButton("Later", null)
                .show()
        }
        refresh()
    }

    private fun testAlarm() {
        val sample = "Dear customer, your SBI YONO account will be blocked today. Update PAN card now: http://sbi-kyc-update.xyz/login"
        val r = MessageAnalyzer.analyze(sample)
        AlertCenter.raise(
            this, AlertCenter.KIND_MESSAGE, sample, "TEST (not a real message)",
            r?.reasons ?: listOf("Test"), r?.severity ?: Severity.CRITICAL
        )
    }

    override fun onResume() {
        super.onResume()
        refresh()
        if (CloudSync.isDue(this)) syncCloud(manual = false)
        if (UpdateManager.isDue(this)) checkForUpdate(manual = false)
    }

    private fun startScan(mode: String) {
        if (!Storage.hasAccess(this)) {
            Toast.makeText(this, "First allow file access", Toast.LENGTH_SHORT).show()
            Storage.request(this, legacyStorage)
            return
        }
        startActivity(Intent(this, ScanActivity::class.java).putExtra(ScanActivity.EXTRA_MODE, mode))
    }

    private fun refresh() {
        val access = Storage.hasAccess(this)
        val realtime = access && Prefs.realtime(this)
        b.cardPermission.isVisible = !access

        val title: String
        val detail: String
        val color: Int
        when {
            !access -> {
                title = "Action needed"
                detail = "Allow file access so Mobisafe can check WhatsApp files and downloads."
                color = Severity.CRITICAL.color
            }
            !realtime -> {
                title = "Partly protected"
                detail = "Turn on real-time protection to block dangerous WhatsApp files the moment they arrive."
                color = Severity.MEDIUM.color
            }
            else -> {
                title = "Protected"
                detail = "Live: WhatsApp files and apps are being scanned all the time."
                color = ContextCompat.getColor(this, R.color.brand)
            }
        }
        b.txtStatus.text = title
        b.txtStatusDetail.text = detail
        b.imgStatus.setColorFilter(color)

        b.switchRealtime.setOnCheckedChangeListener(null)
        b.switchRealtime.isChecked = realtime
        b.switchRealtime.setOnCheckedChangeListener { _, on -> if (on) turnOnRealtime() else turnOffRealtime() }

        b.switchAutoQuarantine.setOnCheckedChangeListener(null)
        b.switchAutoQuarantine.isChecked = Prefs.autoQuarantine(this)
        b.switchAutoQuarantine.setOnCheckedChangeListener { _, on -> Prefs.setAutoQuarantine(this, on); refresh() }

        b.switchAutoDelete.setOnCheckedChangeListener(null)
        b.switchAutoDelete.isChecked = Prefs.autoDelete(this)
        b.switchAutoDelete.isEnabled = Prefs.autoQuarantine(this)
        b.switchAutoDelete.setOnCheckedChangeListener { _, on -> Prefs.setAutoDelete(this, on) }

        val guardOn = Prefs.messageGuard(this)
        val listener = hasListenerAccess()
        b.switchMessageGuard.setOnCheckedChangeListener(null)
        b.switchMessageGuard.isChecked = guardOn
        b.switchMessageGuard.setOnCheckedChangeListener { _, on ->
            if (on) turnOnMessageGuard() else { Prefs.setMessageGuard(this, false); refresh() }
        }
        b.switchAlarmSound.setOnCheckedChangeListener(null)
        b.switchAlarmSound.isChecked = Prefs.alarmSound(this)
        b.switchAlarmSound.setOnCheckedChangeListener { _, on -> Prefs.setAlarmSound(this, on) }
        b.switchVoice.setOnCheckedChangeListener(null)
        b.switchVoice.isChecked = Prefs.voiceWarning(this)
        b.switchVoice.setOnCheckedChangeListener { _, on -> Prefs.setVoiceWarning(this, on) }
        b.switchHindi.setOnCheckedChangeListener(null)
        b.switchHindi.isChecked = Prefs.voiceHindi(this)
        b.switchHindi.setOnCheckedChangeListener { _, on -> Prefs.setVoiceHindi(this, on) }
        b.txtGuardStatus.text = when {
            !guardOn -> "Off. Turn on to get a siren when a scam message, fake bank link or APK arrives on WhatsApp."
            !listener -> "Waiting for Notification access — tap the switch again to open settings."
            else -> "On. Every new WhatsApp message is checked on this phone."
        }
        b.btnFullScreen.isVisible = guardOn && !canFullScreen()

        val pm = getSystemService(PowerManager::class.java)
        b.btnBattery.isVisible = realtime && !pm.isIgnoringBatteryOptimizations(packageName)
        b.txtLive.text = if (!realtime) "Off" else
            "LIVE: new files and new apps are checked instantly; everything is re-checked every 15 minutes.\n" +
                (Prefs.lastAppCheck(this) ?: "First check starts in a few seconds…")

        b.switchCloud.setOnCheckedChangeListener(null)
        b.switchCloud.isChecked = Prefs.cloudEnabled(this)
        b.switchCloud.setOnCheckedChangeListener { _, on -> Prefs.setCloudEnabled(this, on); if (on) { saveCloudUrl(); syncCloud(manual = true) } else refresh() }
        b.txtCloudStatus.text = when {
            !Prefs.cloudEnabled(this) -> "Off — only the built-in rules are used."
            else -> (Prefs.cloudStatus(this) ?: "Not updated yet — tap Update now.") + "\nUpdates every 3 hours. Mobisafe version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})."
        }
        val update = UpdateManager.available(this)
        b.cardUpdate.isVisible = update != null
        if (update != null) b.txtUpdate.text = "Update available: Mobisafe ${update.versionName}"

        showScore(access, realtime)
        b.cardCrash.isVisible = com.mobisafe.app.util.CrashReporter.hasCrash(this)

        b.txtLastScan.text = Prefs.lastScan(this) ?: "No scan yet — start with the WhatsApp scan."

        lifecycleScope.launch {
            val (sigs, quarantined) = withContext(Dispatchers.IO) {
                SignatureDb.count(applicationContext) to Quarantine.count(applicationContext)
            }
            b.btnQuarantine.text = "Open quarantine ($quarantined)"
            b.txtSignatures.text = "$sigs virus signatures loaded, plus built-in checks for fake APKs, disguised files, risky ZIP/RAR archives, macro documents, PDF scripts and fake bank pages."
        }
    }

    private fun turnOnRealtime() {
        if (!Storage.hasAccess(this)) {
            b.switchRealtime.isChecked = false
            Storage.request(this, legacyStorage)
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            enableRealtime()
        }
    }

    private fun enableRealtime() {
        Prefs.setRealtime(this, true)
        ContextCompat.startForegroundService(this, Intent(this, ProtectionService::class.java))
        refresh()
    }

    private fun turnOffRealtime() {
        Prefs.setRealtime(this, false)
        stopService(Intent(this, ProtectionService::class.java))
        refresh()
    }

    private fun importSignatures(uri: Uri) {
        lifecycleScope.launch {
            val added = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openInputStream(uri)?.bufferedReader()?.let { SignatureDb.importFrom(applicationContext, it) } ?: 0
                } catch (e: Exception) {
                    -1
                }
            }
            val msg = if (added < 0) "Couldn't read that file" else "Added $added new virus signatures"
            Toast.makeText(this@MainActivity, msg, Toast.LENGTH_LONG).show()
            refresh()
        }
    }
}
