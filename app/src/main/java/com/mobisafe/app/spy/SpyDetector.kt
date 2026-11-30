package com.mobisafe.app.spy

import android.Manifest
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import com.mobisafe.app.cloud.CloudClient
import com.mobisafe.app.cloud.RuleBook
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.Severity
import java.io.File
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale

/**
 * Looks for signs that someone can watch, mirror, control or steal from this phone:
 * remote-control apps, screen readers, notification readers, fake/modded WhatsApp,
 * sideloaded keyboards / SMS apps (bank OTP theft), debugging, casting, no screen lock…
 */
class SpyDetector(private val ctx: Context, private val useCloud: Boolean = false) {

    private enum class Tag { ACCESSIBILITY, NOTIFICATIONS, ADMIN, INSTALL, KEYBOARD, SMS_APP, OTHER }
    private class Issues { val reasons = mutableListOf<Pair<Severity, String>>(); val tags = mutableSetOf<Tag>() }

    private val pm = ctx.packageManager
    private val cr = ctx.contentResolver
    private val apps = LinkedHashMap<String, Issues>()
    private val rules = RuleBook.get()
    private val TRUSTED_STORES = rules.trustedStores
    private val INSTALLERS_OK = rules.trustedStores + INSTALLER_APPS
    private val sideloaded = mutableListOf<ApplicationInfo>()
    private val installerCache = HashMap<String, String?>()

    private fun flag(pkg: String, sev: Severity, msg: String, tag: Tag = Tag.OTHER) {
        if (pkg == ctx.packageName) return
        val i = apps.getOrPut(pkg) { Issues() }
        if (i.reasons.none { it.second == msg }) i.reasons.add(sev to msg)
        i.tags.add(tag)
    }

    fun run(): List<Finding> {
        val out = mutableListOf<Finding>()
        checkScreenMirroring(out)
        checkDebugging(out)
        checkScreenLock(out)
        checkSecurityPatch(out)
        checkRoot(out)
        if (com.mobisafe.app.util.WifiGuard.currentIsOpen(ctx) == true) {
            out.add(Finding("wifi", "Connected to an open Wi-Fi",
                "• This Wi-Fi has no password — others on it may watch or redirect your traffic.\n• Use mobile data for bank, UPI and shopping apps until you're on a trusted Wi-Fi.",
                Severity.MEDIUM, actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Wi-Fi settings", Settings.ACTION_WIFI_SETTINGS))))
        }

        // Apps that can see / read everything
        enabledComponents("enabled_accessibility_services").forEach { pkg ->
            if (!isSystem(pkg)) {
                if (fromStore(pkg)) flag(pkg, Severity.MEDIUM, "Accessibility access is ON: it can see your screen (WhatsApp chats, bank apps), read what you type and tap buttons for you. Keep it only if you know why this app needs it.", Tag.ACCESSIBILITY)
                else flag(pkg, Severity.CRITICAL, "Accessibility access is ON for an app from outside the Play Store. This is exactly how banking trojans and remote-control spy apps take over phones and empty bank accounts.", Tag.ACCESSIBILITY)
            }
        }
        enabledComponents("enabled_notification_listeners").forEach { pkg ->
            if (!isSystem(pkg)) {
                if (fromStore(pkg)) flag(pkg, Severity.LOW, "Can read all notifications — including WhatsApp messages and bank OTPs. Fine for smartwatch apps; remove it if you don't recognise it.", Tag.NOTIFICATIONS)
                else flag(pkg, Severity.HIGH, "App from outside the Play Store that reads all notifications — it can copy your WhatsApp messages and bank OTPs.", Tag.NOTIFICATIONS)
            }
        }
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        dpm?.activeAdmins?.forEach { cn ->
            if (!isSystem(cn.packageName)) flag(cn.packageName, Severity.HIGH, "Is a 'device administrator', which blocks normal uninstall. Remove its admin rights first (Settings › Security › Device admin apps), then uninstall.", Tag.ADMIN)
        }

        // Keyboards: a fake keyboard records every password, PIN and OTP you type
        enabledComponents(Settings.Secure.ENABLED_INPUT_METHODS).forEach { pkg ->
            if (!isSystem(pkg) && !fromStore(pkg)) flag(pkg, Severity.CRITICAL, "Keyboard installed from outside the Play Store. A keyboard sees every password, UPI PIN and OTP you type. Switch to Gboard/Samsung keyboard and uninstall this.", Tag.KEYBOARD)
        }
        // Default SMS app: controls every bank OTP SMS
        try {
            Telephony.Sms.getDefaultSmsPackage(ctx)?.let { pkg ->
                if (!isSystem(pkg) && !fromStore(pkg)) flag(pkg, Severity.CRITICAL, "Set as your default SMS app but NOT from the Play Store — it receives every bank OTP. Change the default SMS app to Google Messages, then uninstall this.", Tag.SMS_APP)
            }
        } catch (e: Exception) { }

        // Known remote-control / screen-sharing apps
        rules.remoteApps.forEach { (pkg, label) ->
            if (isInstalled(pkg)) flag(pkg, Severity.HIGH, "$label lets another person see and control your screen. Fraudsters posing as 'bank customer care', 'KYC update' or 'refund' ask victims to install it. Uninstall unless you use it yourself.")
        }
        rules.mirrorApps.forEach { (pkg, label) ->
            if (isInstalled(pkg)) flag(pkg, Severity.LOW, "$label shows this phone (messages, notifications, screen) on a computer. Check that only your own computer is linked.")
        }

        scanInstalledApps()
        if (useCloud) cloudReputation()
        apps.forEach { (pkg, issues) -> out.add(appFinding(pkg, issues)) }
        out.addAll(whatsAppAdvice())
        return out.sortedByDescending { it.severity.rank }
    }

    // ---------- device checks ----------

    private fun checkScreenMirroring(out: MutableList<Finding>) {
        val dm = ctx.getSystemService(DisplayManager::class.java) ?: return
        val casting = dm.getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION)
        if (casting.isNotEmpty()) {
            out.add(
                Finding(
                    "display", "Your screen is being mirrored right now",
                    "• This phone's screen is being sent to: ${casting.joinToString { it.name }}.\n• If you didn't start casting/screen-mirroring yourself, stop it now and check the apps listed below.",
                    Severity.HIGH,
                    actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Cast settings", Settings.ACTION_CAST_SETTINGS))
                )
            )
        }
    }

    private fun checkDebugging(out: MutableList<Finding>) {
        if (Settings.Global.getInt(cr, "adb_wifi_enabled", 0) == 1) {
            out.add(Finding("adbwifi", "Wireless debugging is ON",
                "• Someone on the same Wi-Fi can pair with the phone and control it, copy files and install apps. Turn it off.",
                Severity.HIGH, actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Developer options", Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))))
        }
        if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1) {
            out.add(Finding("adb", "USB debugging is ON",
                "• A computer plugged into this phone can control it and install apps. Turn it off unless you are developing apps.",
                Severity.MEDIUM, actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Developer options", Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))))
        }
    }

    private fun checkScreenLock(out: MutableList<Finding>) {
        val km = ctx.getSystemService(KeyguardManager::class.java) ?: return
        if (!km.isDeviceSecure) {
            out.add(Finding("lock", "No screen lock",
                "• Anyone who picks up this phone can open WhatsApp, read OTPs and use UPI apps. Set a PIN, pattern or fingerprint.",
                Severity.HIGH, actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Set screen lock", Settings.ACTION_SECURITY_SETTINGS))))
        }
    }

    private fun checkSecurityPatch(out: MutableList<Finding>) {
        try {
            val patch = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(Build.VERSION.SECURITY_PATCH) ?: return
            val limit = Calendar.getInstance().apply { add(Calendar.MONTH, -12) }.time
            if (patch.before(limit)) {
                out.add(Finding("patch", "Security updates are old (${Build.VERSION.SECURITY_PATCH})",
                    "• Phones without recent security updates can be hacked through known holes. Install any system update available; if none come any more, avoid banking on this phone.",
                    Severity.MEDIUM, actions = listOf(Action(Action.Type.OPEN_SETTINGS, "Check for update", "android.settings.SYSTEM_UPDATE_SETTINGS"))))
            }
        } catch (e: Exception) { }
    }

    private fun checkRoot(out: MutableList<Finding>) {
        val su = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk")
        if (su.any { File(it).exists() } || isInstalled("com.topjohnwu.magisk")) {
            out.add(Finding("root", "Phone is rooted",
                "• Root removes Android's protection between apps — any app given root can read WhatsApp chats and bank app data. Unroot if you didn't do this yourself.",
                Severity.MEDIUM))
        }
    }

    // ---------- per-app checks ----------

    @Suppress("DEPRECATION")
    private fun installedPackages(): List<PackageInfo> = try {
        if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        else pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
    } catch (e: Exception) {
        emptyList()
    }

    private fun scanInstalledApps() {
        for (pi in installedPackages()) {
            val ai = pi.applicationInfo ?: continue
            val pkg = pi.packageName
            if (pkg == ctx.packageName) continue
            val system = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            val requested = pi.requestedPermissions?.toSet() ?: emptySet()

            if (Manifest.permission.REQUEST_INSTALL_PACKAGES in requested && pkg !in INSTALLERS_OK &&
                opAllowed("android:request_install_packages", ai.uid, pkg)
            ) {
                val who = if (pkg.contains("whatsapp") || pkg.contains("chrome") || pkg.contains("telegram")) " A fake APK received here installs in two taps." else ""
                flag(pkg, Severity.MEDIUM, "Allowed to install other apps.$who Turn this off unless you really need it.", Tag.INSTALL)
            }

            // WhatsApp: modded copies and copies not from an app store
            if (pkg.contains("whatsapp", ignoreCase = true) && pkg !in OFFICIAL_WHATSAPP && !system) {
                flag(pkg, Severity.CRITICAL, "Unofficial / modded WhatsApp (like GB, FM or Yo WhatsApp). These copies are not from WhatsApp, can contain spyware that leaks your chats and contacts, and can get your number banned. Uninstall and use the official WhatsApp from the Play Store.")
            }
            if (pkg in OFFICIAL_WHATSAPP && !system && !fromStore(pkg)) {
                flag(pkg, Severity.HIGH, "This WhatsApp was NOT installed from the Play Store. It may be a fake or tampered copy. Back up chats, uninstall it and reinstall WhatsApp from the Play Store.")
            }
            if (pkg in rules.moddedWhatsApp && !system) {
                flag(pkg, Severity.CRITICAL, "Unofficial modded WhatsApp — can leak chats and contacts. Use the official WhatsApp only.")
            }

            if (system) continue
            if (fromStore(pkg)) continue
            sideloaded.add(ai)

            // Sideloaded app: look at what it can do
            val granted = grantedPermissions(pi)
            val bits = mutableListOf<String>()
            val sms = Manifest.permission.READ_SMS in granted || Manifest.permission.RECEIVE_SMS in granted
            if (sms) bits.add("read your SMS and bank OTPs")
            val hidden = pm.getLaunchIntentForPackage(pkg) == null
            if (hidden) bits.add("hides its app icon")
            val overlay = Manifest.permission.SYSTEM_ALERT_WINDOW in requested &&
                opAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, pkg)
            if (overlay) bits.add("draw fake screens over bank apps")
            if (Manifest.permission.READ_CALL_LOG in granted) bits.add("read your call history")
            if (Manifest.permission.READ_CONTACTS in granted) bits.add("read your contacts")
            if (Manifest.permission.RECORD_AUDIO in granted) bits.add("use the microphone")
            if (Manifest.permission.CAMERA in granted) bits.add("use the camera")
            if (Manifest.permission.ACCESS_FINE_LOCATION in granted) bits.add("track your location")
            if (bits.isEmpty()) continue
            val strong = sms || hidden || overlay
            val sev = when {
                strong && (sms && overlay || hidden) -> Severity.CRITICAL
                strong -> Severity.HIGH
                bits.size >= 3 -> Severity.MEDIUM
                else -> Severity.LOW
            }
            flag(pkg, sev, "Installed from outside the Play Store and can: ${bits.joinToString()}.")
        }
    }

    /**
     * Fingerprints every app installed from outside the Play Store and asks Mobisafe Cloud whether it is
     * known malware. Results are cached per app version so each app is only uploaded-as-hash once.
     */
    private fun cloudReputation() {
        if (!CloudClient.enabled(ctx) || sideloaded.isEmpty()) return
        val cache = ctx.getSharedPreferences("app_reputation", Context.MODE_PRIVATE)
        val toAsk = HashMap<String, MutableList<String>>() // sha -> packages
        for (ai in sideloaded) {
            val pkg = ai.packageName
            @Suppress("DEPRECATION")
            val stamp = try { pm.getPackageInfo(pkg, 0).lastUpdateTime } catch (e: Exception) { 0L }
            val key = "$pkg|$stamp"
            val known = cache.getString(key, null)
            if (known != null) {
                if (known.startsWith("bad:")) flagMalware(pkg, known.removePrefix("bad:"))
                continue
            }
            val apk = File(ai.sourceDir ?: continue)
            if (!apk.canRead() || apk.length() > 200L * 1024 * 1024) continue
            val sha = try { com.mobisafe.app.scanner.FileTypes.sha256(apk) } catch (e: Exception) { continue }
            toAsk.getOrPut(sha) { mutableListOf() }.add(key)
            if (toAsk.size >= 40) break
        }
        if (toAsk.isEmpty()) return
        val bad = CloudClient.checkHashes(ctx, toAsk.keys.toList())
        val e = cache.edit()
        for ((sha, keys) in toAsk) {
            val name = bad[sha]
            keys.forEach { key ->
                e.putString(key, if (name != null) "bad:$name" else "ok")
                if (name != null) flagMalware(key.substringBefore('|'), name)
            }
        }
        e.apply()
    }

    private fun flagMalware(pkg: String, name: String) {
        flag(pkg, Severity.CRITICAL, "Mobisafe Cloud: this app is KNOWN MALWARE ($name). Uninstall it now and change your banking passwords from another phone.")
    }

    private fun appFinding(pkg: String, issues: Issues): Finding {
        val label = try { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() } catch (e: Exception) { pkg }
        val system = isSystem(pkg)
        val actions = mutableListOf<Action>()
        if (Tag.ADMIN in issues.tags) actions.add(Action(Action.Type.OPEN_SETTINGS, "Remove admin", Settings.ACTION_SECURITY_SETTINGS))
        if (!system) actions.add(Action(Action.Type.UNINSTALL_APP, "Uninstall", pkg))
        when {
            Tag.ACCESSIBILITY in issues.tags -> actions.add(Action(Action.Type.OPEN_SETTINGS, "Accessibility", Settings.ACTION_ACCESSIBILITY_SETTINGS))
            Tag.NOTIFICATIONS in issues.tags -> actions.add(Action(Action.Type.OPEN_SETTINGS, "Notification access", Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            Tag.KEYBOARD in issues.tags -> actions.add(Action(Action.Type.OPEN_SETTINGS, "Keyboards", Settings.ACTION_INPUT_METHOD_SETTINGS))
            Tag.SMS_APP in issues.tags -> actions.add(Action(Action.Type.OPEN_SETTINGS, "Default apps", Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
            Tag.INSTALL in issues.tags -> actions.add(Action(Action.Type.OPEN_SETTINGS, "Turn off installs", Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
        }
        if (actions.size < 3) actions.add(Action(Action.Type.APP_INFO, "App info", pkg))
        val detail = issues.reasons.sortedByDescending { it.first.rank }.joinToString("\n") { "• " + it.second } +
            "\n\nInstalled from: ${storeName(installerOf(pkg))}\nPackage: $pkg"
        return Finding(
            id = "app:$pkg", title = label, detail = detail,
            severity = issues.reasons.maxBy { it.first.rank }.first,
            packageName = pkg, actions = actions.take(3)
        )
    }

    private fun whatsAppAdvice(): List<Finding> {
        val wa = OFFICIAL_WHATSAPP.firstOrNull { isInstalled(it) } ?: return emptyList()
        val open = listOf(Action(Action.Type.OPEN_APP, "Open WhatsApp", wa))
        return listOf(
            Finding("wa_linked", "WhatsApp: check Linked devices",
                "• WhatsApp › ⋮ (top right) › Linked devices.\n• Any computer or browser listed there can read ALL your chats live — this is the most common way WhatsApp gets 'mirrored'.\n• Tap any device you don't recognise › Log out.",
                Severity.INFO, actions = open),
            Finding("wa_2fa", "WhatsApp: turn on Two-step verification",
                "• WhatsApp › Settings › Account › Two-step verification › Turn on.\n• Stops anyone from taking over your WhatsApp even if they trick you into sharing the 6-digit SMS code.",
                Severity.INFO, actions = open),
            Finding("wa_privacy", "WhatsApp: stop risky auto-downloads and strangers",
                "• Settings › Storage and data › Media auto-download: set Documents to 'No media'.\n• Settings › Privacy › Groups: 'My contacts' (stops strangers adding you to scam groups).\n• Settings › Privacy › Calls: 'Silence unknown callers'.\n• Settings › Privacy › Advanced: 'Protect IP address in calls'.",
                Severity.INFO, actions = open),
            Finding("wa_rules", "Rules that stop most WhatsApp & bank frauds",
                "• Never install an .apk sent on WhatsApp — banks, RTO, electricity boards and the government never send apps.\n• Never share OTPs, the WhatsApp 6-digit code or your UPI PIN. You never need a PIN to RECEIVE money.\n• Never install AnyDesk / TeamViewer / screen-share apps at a caller's request.\n• Open bank apps only from the Play Store icon, never from a link.\n• If money is stolen: call 1930 or report at cybercrime.gov.in immediately.",
                Severity.INFO)
        )
    }

    // ---------- helpers ----------

    private fun enabledComponents(key: String): List<String> =
        (Settings.Secure.getString(cr, key) ?: "").split(':')
            .mapNotNull { ComponentName.unflattenFromString(it.trim())?.packageName }
            .distinct()

    private fun isInstalled(pkg: String): Boolean = try {
        pm.getApplicationInfo(pkg, 0); true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    private fun isSystem(pkg: String): Boolean = try {
        val ai = pm.getApplicationInfo(pkg, 0)
        (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
    } catch (e: Exception) {
        false
    }

    @Suppress("DEPRECATION")
    private fun installerOf(pkg: String): String? = installerCache.getOrPut(pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
            else pm.getInstallerPackageName(pkg)
        } catch (e: Exception) {
            null
        }
    }

    private fun fromStore(pkg: String) = installerOf(pkg) in TRUSTED_STORES

    private fun storeName(installer: String?): String = when (installer) {
        null -> "unknown — installed manually (sideloaded)"
        "com.android.vending" -> "Google Play Store"
        in TRUSTED_STORES -> "phone maker's app store"
        else -> "$installer (not an app store)"
    }

    private fun grantedPermissions(pi: PackageInfo): Set<String> {
        val req = pi.requestedPermissions ?: return emptySet()
        val flags = pi.requestedPermissionsFlags ?: return emptySet()
        return req.filterIndexed { i, _ ->
            i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }.toSet()
    }

    @Suppress("DEPRECATION")
    private fun opAllowed(op: String, uid: Int, pkg: String): Boolean = try {
        val aom = ctx.getSystemService(AppOpsManager::class.java)
        val mode = if (Build.VERSION.SDK_INT >= 29) aom.unsafeCheckOpNoThrow(op, uid, pkg) else aom.checkOpNoThrow(op, uid, pkg)
        mode == AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) {
        false
    }

    companion object {
        private val INSTALLER_APPS = setOf("com.google.android.packageinstaller", "com.android.packageinstaller")
        private val OFFICIAL_WHATSAPP = listOf("com.whatsapp", "com.whatsapp.w4b")
    }
}
