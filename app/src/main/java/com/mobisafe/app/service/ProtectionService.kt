package com.mobisafe.app.service

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.os.Build
import android.os.FileObserver
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.util.Log
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.mobisafe.app.alert.AlertCenter
import com.mobisafe.app.cloud.CloudSync
import com.mobisafe.app.cloud.UpdateManager
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.FileScanner
import com.mobisafe.app.scanner.Quarantine
import com.mobisafe.app.spy.SpyDetector
import com.mobisafe.app.util.Locations
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Storage
import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Live, always-on protection:
 *  • every new WhatsApp / Telegram / download file is checked the instant it lands (FileObserver)
 *  • every newly installed or updated app is checked the instant it is installed
 *  • any change to screen-reading, notification-reading, keyboard or debugging access is checked instantly
 *  • a background sweep re-checks all WhatsApp files and all apps every 15 minutes
 */
class ProtectionService : Service() {

    private val observers = mutableListOf<FileObserver>()
    private val worker: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
    private val recent = HashMap<String, Long>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var sweep: ScheduledFuture<*>? = null
    private var pendingAppCheck: ScheduledFuture<*>? = null
    private var receiverRegistered = false
    private var lastSweep = 0L
    private var wifiCallback: android.net.ConnectivityManager.NetworkCallback? = null
    private var lastFullSweep = 0L
    private val settingsObserver = object : ContentObserver(mainHandler) {
        override fun onChange(selfChange: Boolean) = scheduleAppCheck(null, 2)
    }

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pkg = intent.data?.schemeSpecificPart ?: return
            if (pkg == packageName) return
            scheduleAppCheck(pkg, 3) // give Android a moment to finish installing
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        ServiceCompat.startForeground(
            this, Notifications.FG_ID, Notifications.foreground(this),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!Prefs.realtime(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (Storage.hasAccess(this)) startWatchingFiles()
        startWatchingApps()
        if (wifiCallback == null) wifiCallback = com.mobisafe.app.util.WifiGuard.watch(this) { Notifications.openWifi(this) }
        if (sweep == null) {
            sweep = worker.scheduleWithFixedDelay({ fullSweep() }, 20, SWEEP_MINUTES * 60, TimeUnit.SECONDS)
        }
        return START_STICKY
    }

    // ---------- files ----------

    @Suppress("DEPRECATION")
    private fun startWatchingFiles() {
        observers.forEach { it.stopWatching() }
        observers.clear()
        for (dir in Locations.watchDirs()) {
            val o = object : FileObserver(dir.absolutePath, FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO) {
                override fun onEvent(event: Int, path: String?) {
                    if (path == null) return
                    val f = File(dir, path)
                    worker.execute { checkNewFile(f) }
                }
            }
            o.startWatching()
            observers.add(o)
        }
        Log.i(TAG, "Live-watching ${observers.size} folders")
    }

    private fun checkNewFile(f: File) {
        try {
            Thread.sleep(300) // let WhatsApp finish writing
            if (!f.isFile) return
            val key = f.absolutePath
            val now = System.currentTimeMillis()
            synchronized(recent) {
                val last = recent[key]
                if (last != null && now - last < 10_000) return
                recent[key] = now
                if (recent.size > 500) recent.clear()
            }
            if (key in Prefs.ignored(this)) return
            Prefs.addLiveChecked(this, 1)
            Prefs.setLiveStatus(this, "Checked new file: ${f.name}")
            val finding = FileScanner(this).scanFile(f) ?: return
            handleFileThreat(f, finding, alarm = true)
        } catch (e: Exception) {
            Log.w(TAG, "check failed for ${f.name}", e)
        }
    }

    /** Removes a dangerous file (if auto-block is on) and raises the alarm. Returns true if removed. */
    private fun handleFileThreat(f: File, finding: Finding, alarm: Boolean): Boolean {
        if (finding.severity.rank < Severity.MEDIUM.rank) return false
        val dangerous = finding.severity.rank >= Severity.HIGH.rank
        var removed = false
        if (dangerous && Prefs.autoQuarantine(this)) {
            removed = if (Prefs.autoDelete(this)) f.delete()
            else Quarantine.add(this, f, finding.detail, finding.severity)
        }
        if (dangerous && alarm) {
            val reasons = finding.detail.substringBefore("\n\nLocation:").lines().map { it.removePrefix("• ") }
            val from = if (Locations.isWhatsAppPath(f.absolutePath)) "WhatsApp" else "a download"
            AlertCenter.raise(this, AlertCenter.KIND_FILE, f.name, from, reasons, finding.severity, f.absolutePath, removed)
        } else if (!dangerous) {
            Notifications.threat(this, finding)
        }
        return removed
    }

    // ---------- apps & settings ----------

    private fun startWatchingApps() {
        if (!receiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }
            ContextCompat.registerReceiver(this, packageReceiver, filter, ContextCompat.RECEIVER_EXPORTED)
            val cr = contentResolver
            listOf("enabled_accessibility_services", "enabled_notification_listeners", "enabled_input_methods", "default_input_method")
                .forEach { cr.registerContentObserver(Settings.Secure.getUriFor(it), false, settingsObserver) }
            listOf(Settings.Global.ADB_ENABLED, "adb_wifi_enabled")
                .forEach { cr.registerContentObserver(Settings.Global.getUriFor(it), false, settingsObserver) }
            receiverRegistered = true
        }
    }

    @Synchronized
    private fun scheduleAppCheck(pkg: String?, delaySeconds: Long) {
        if (pkg == null) pendingAppCheck?.cancel(false) // collapse bursts of settings changes
        val f = worker.schedule({ checkApps(pkg) }, delaySeconds, TimeUnit.SECONDS)
        if (pkg == null) pendingAppCheck = f
    }

    /**
     * Runs the spy / WhatsApp / bank-safety check. Alarms only for HIGH/CRITICAL problems
     * that haven't been alarmed before (or for the app that was just installed).
     */
    private fun checkApps(justInstalled: String?) {
        try {
            val all = SpyDetector(this, useCloud = true).run()
            val serious = all.filter { it.severity.rank >= Severity.HIGH.rank }
            Prefs.setSpyIssues(this, serious.size)
            val keys = serious.map { it.id + ":" + it.severity.name }.toSet()
            val already = Prefs.alertedKeys(this)

            val fresh = if (justInstalled != null) {
                serious.filter { it.packageName == justInstalled }
            } else {
                serious.filter { (it.id + ":" + it.severity.name) !in already }
            }
            Prefs.setAlertedKeys(this, keys)

            if (justInstalled != null && fresh.isEmpty()) {
                all.firstOrNull { it.packageName == justInstalled && it.severity.rank >= Severity.MEDIUM.rank }?.let {
                    Notifications.summary(this, "Check this new app: ${it.title}", it.detail.substringBefore("\n\nInstalled from"))
                }
            }

            when (fresh.size) {
                0 -> {}
                1 -> {
                    val f = fresh[0]
                    AlertCenter.raise(
                        this, AlertCenter.KIND_APP, f.title,
                        if (f.packageName != null) "installed apps" else "phone settings",
                        f.detail.substringBefore("\n\nInstalled from").lines().map { it.removePrefix("• ") },
                        f.severity, packageName = f.packageName
                    )
                }
                else -> AlertCenter.raise(
                    this, AlertCenter.KIND_APP, "${fresh.size} dangerous apps / settings", "apps and settings",
                    fresh.map { "${it.title}: " + it.detail.lineSequence().first().removePrefix("• ") },
                    fresh.maxBy { it.severity.rank }.severity
                )
            }
            Prefs.setLastAppCheck(this, "Apps last checked ${now()} — ${serious.size} serious problem(s)")
        } catch (e: Exception) {
            Log.w(TAG, "app check failed", e)
        }
    }

    // ---------- 15-minute sweep ----------

    private fun fullSweep() {
        if (!Prefs.realtime(this)) return
        mainHandler.post { Notifications.updateForeground(this, "Live: checking WhatsApp files and apps…") }
        Prefs.setLiveStatus(this, "Checking WhatsApp, Telegram and Downloads…")
        var files = 0
        var removed = 0
        var threats = 0
        if (Storage.hasAccess(this)) {
            // Quick sweep = files changed since the last sweep; a full re-check of everything once a day
            val nowMs = System.currentTimeMillis()
            val full = nowMs - lastFullSweep > 24 * 60 * 60 * 1000L
            val since = if (full) 0L else lastSweep - 60_000L
            val summary = FileScanner(this).scanTree(Locations.quickScanDirs(), AtomicBoolean(false), since) { _, _ -> }
            lastSweep = nowMs
            if (full) lastFullSweep = nowMs
            files = summary.filesScanned
            Prefs.addLiveChecked(this, files)
            for (f in summary.findings) {
                val path = f.filePath ?: continue
                if (f.severity.rank < Severity.MEDIUM.rank) continue
                threats++
                // One combined alarm below instead of one per file
                if (handleFileThreat(File(path), f, alarm = false)) removed++
            }
            val dangerous = summary.findings.filter { it.severity.rank >= Severity.HIGH.rank }
            if (dangerous.isNotEmpty()) {
                AlertCenter.raise(
                    this, AlertCenter.KIND_FILE,
                    if (dangerous.size == 1) dangerous[0].title else "${dangerous.size} dangerous files",
                    "WhatsApp / Downloads (background check)",
                    dangerous.map { it.title + ": " + it.detail.lineSequence().first().removePrefix("• ") },
                    dangerous.maxBy { it.severity.rank }.severity,
                    dangerous[0].filePath, removed > 0
                )
            }
            Prefs.setLastScan(this, "Live check ${now()}: $files files checked (WhatsApp, Telegram, Downloads) — " +
                if (threats == 0) "no threats ✓" else "$threats threat(s), $removed removed")
        }
        // Regular updates from Mobisafe Cloud: virus signatures, detection rules, app version
        if (CloudSync.isDue(this)) CloudSync.syncAll(this)
        if (UpdateManager.isDue(this)) {
            UpdateManager.check(this)?.let { u ->
                if (Prefs.notifiedUpdate(this) < u.versionCode) {
                    Notifications.updateAvailable(this, u.versionName)
                    Prefs.setNotifiedUpdate(this, u.versionCode)
                }
            }
        }
        checkApps(null)
        weeklyReport()
        val status = "Live • last check ${now()} • $files files • " + if (threats == 0) "all clear" else "$threats threat(s)"
        mainHandler.post { Notifications.updateForeground(this, status) }
        Prefs.setLiveStatus(this, status)
    }

    /** Once a week: what Mobisafe did, from the on-phone history. */
    private fun weeklyReport() {
        val nowMs = System.currentTimeMillis()
        val last = Prefs.lastWeeklyReportMs(this)
        if (last == 0L) { Prefs.setLastWeeklyReportMs(this, nowMs); return }
        if (nowMs - last < 7 * 24 * 60 * 60 * 1000L) return
        val week = com.mobisafe.app.util.HistoryLog.all(this).filter { it.time > last }
        val danger = week.count { it.severity.rank >= Severity.HIGH.rank }
        val text = (if (danger == 0) "A safe week: no dangerous files, messages or apps found. ✓"
            else "$danger threat(s) stopped this week.") +
            "\n${week.size} event(s) in total. Mobisafe checked your WhatsApp files and apps every 15 minutes." +
            "\nOpen Mobisafe to see your security score."
        Notifications.weeklyReport(this, text)
        Prefs.setLastWeeklyReportMs(this, nowMs)
    }

    private fun now() = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date())

    override fun onDestroy() {
        observers.forEach { it.stopWatching() }
        observers.clear()
        if (receiverRegistered) {
            try { unregisterReceiver(packageReceiver) } catch (e: Exception) { }
            contentResolver.unregisterContentObserver(settingsObserver)
            receiverRegistered = false
        }
        com.mobisafe.app.util.WifiGuard.stop(this, wifiCallback)
        wifiCallback = null
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "MobisafeProtection"
        private const val SWEEP_MINUTES = 15L
    }
}
