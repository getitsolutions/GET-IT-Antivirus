package com.mobisafe.app.util

import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Telephony
import com.mobisafe.app.scanner.NameRules
import com.mobisafe.app.scanner.Quarantine
import java.io.File

/**
 * "Clean memory": frees RAM by closing background apps, and removes junk that is safe to delete.
 * Never touches photos, videos, documents or chats.
 */
object Cleaner {

    data class Category(
        val id: String,
        val title: String,
        val description: String,
        val files: List<File>,
        val quarantineIds: List<String> = emptyList(),
        val bytes: Long,
        val checkedByDefault: Boolean = true
    )

    /** Closes apps running in the background (not WhatsApp, Telegram, your SMS app or Mobisafe). Returns freed bytes. */
    @Suppress("DEPRECATION")
    fun freeRam(c: Context): Long {
        val am = c.getSystemService(ActivityManager::class.java) ?: return 0
        val before = DeviceStats.ram(c).used
        val keep = mutableSetOf(c.packageName, "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "com.android.vending")
        try { Telephony.Sms.getDefaultSmsPackage(c)?.let { keep.add(it) } } catch (e: Exception) { }
        val pm = c.packageManager
        val apps = try {
            if (Build.VERSION.SDK_INT >= 33) pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            else pm.getInstalledApplications(0)
        } catch (e: Exception) { emptyList() }
        for (ai in apps) {
            if ((ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 || ai.packageName in keep) continue
            try { am.killBackgroundProcesses(ai.packageName) } catch (e: Exception) { }
        }
        System.gc()
        Thread.sleep(1500)
        return (before - DeviceStats.ram(c).used).coerceAtLeast(0)
    }

    /** Finds junk. Slow on big folders — call off the main thread. */
    fun findJunk(c: Context): List<Category> {
        val root = Locations.root
        val out = mutableListOf<Category>()

        // 1. Leftover app installers (APK) — also a security risk
        val apks = walk(Locations.quickScanDirs() + File(root, "Download")) { f -> NameRules.ext(f.name) in NameRules.APK_EXT }
            .distinctBy { it.absolutePath }
        out.add(Category("apk", "Leftover app installers (APK)",
            "Install files left in Downloads, WhatsApp and Telegram. Apps already installed keep working.", apks, bytes = apks.sumOf { it.length() }))

        // 2. Viewed WhatsApp statuses (WhatsApp deletes them after 24 h anyway)
        val statuses = walk(Locations.whatsappDirs().map { File(it, ".Statuses") }) { true }
        out.add(Category("statuses", "Viewed WhatsApp statuses",
            "Copies of statuses you already watched.", statuses, bytes = statuses.sumOf { it.length() }))

        // 3. Thumbnail cache (Android recreates it when needed)
        val thumbs = walk(listOf(File(root, "DCIM/.thumbnails"), File(root, "Pictures/.thumbnails"))) { true }
        out.add(Category("thumbs", "Photo thumbnail cache",
            "Small preview images. Your photos are not touched; previews are re-made when needed.", thumbs, bytes = thumbs.sumOf { it.length() }))

        // 4. Mobisafe's own temporary files
        val temp = walk(listOfNotNull(c.cacheDir, c.externalCacheDir)) { true }
        out.add(Category("temp", "Mobisafe temporary files",
            "Downloaded updates and files you checked.", temp, bytes = temp.sumOf { it.length() }))

        // 5. Old quarantined threats (older than 30 days)
        val old = Quarantine.list(c).filter { System.currentTimeMillis() - it.time > 30L * 24 * 60 * 60 * 1000 }
        out.add(Category("quarantine", "Old quarantined threats",
            "Dangerous files locked away more than 30 days ago.", emptyList(), old.map { it.id }, old.sumOf { it.size }))

        // 6. Empty files in WhatsApp / Downloads (broken downloads)
        val empty = walk(Locations.quickScanDirs()) { it.length() == 0L }
        out.add(Category("empty", "Empty / broken files", "Failed downloads with no content.", empty, bytes = 0, checkedByDefault = true))

        return out.filter { it.files.isNotEmpty() || it.quarantineIds.isNotEmpty() }
    }

    /** Deletes the chosen categories. Returns (files removed, bytes freed). */
    fun clean(c: Context, categories: List<Category>): Pair<Int, Long> {
        var n = 0
        var bytes = 0L
        for (cat in categories) {
            for (f in cat.files) {
                val len = f.length()
                if (f.delete()) { n++; bytes += len }
            }
            for (id in cat.quarantineIds) {
                if (Quarantine.delete(c, id)) n++
            }
            if (cat.quarantineIds.isNotEmpty()) bytes += cat.bytes
        }
        return n to bytes
    }

    private fun walk(roots: List<File>, accept: (File) -> Boolean): List<File> {
        val out = mutableListOf<File>()
        val stack = ArrayDeque<Pair<File, Int>>()
        roots.filter { it.exists() }.forEach { stack.addLast(it to 0) }
        val seen = HashSet<String>()
        while (stack.isNotEmpty() && out.size < 20_000) {
            val (f, depth) = stack.removeLast()
            if (!seen.add(f.absolutePath)) continue
            if (f.isDirectory) {
                if (depth < 8 && !Locations.isSkipped(f)) f.listFiles()?.forEach { stack.addLast(it to depth + 1) }
            } else if (f.isFile && accept(f)) out.add(f)
        }
        return out
    }
}
