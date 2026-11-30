package com.mobisafe.app.util

import android.os.Environment
import java.io.File
import java.util.Locale

/** Folders where WhatsApp, Telegram and the browser save received files. */
object Locations {
    val root: File get() = Environment.getExternalStorageDirectory()

    // Every place WhatsApp / WhatsApp Business keep media (new Android 11+ path and the old path).
    private val WHATSAPP = listOf(
        "Android/media/com.whatsapp/WhatsApp/Media",
        "Android/media/com.whatsapp.w4b/WhatsApp Business/Media",
        "WhatsApp/Media",
        "WhatsApp Business/Media"
    )

    private val OTHER = listOf(
        "Android/media/org.telegram.messenger/Telegram",
        "Android/media/org.telegram.messenger.web/Telegram",
        "Telegram",
        "Download",
        "Documents",
        "Bluetooth"
    )

    // WhatsApp sub-folders watched live. Images/Video are included because spy apps are
    // often sent as fake "photos" (an APK renamed to .jpg).
    private val WA_SUBFOLDERS = listOf(
        "WhatsApp Documents", "WhatsApp Documents/Sent", "WhatsApp Documents/Private",
        "WhatsApp Images", "WhatsApp Video", "WhatsApp Audio", "WhatsApp Animated Gifs",
        "WhatsApp Business Documents", "WhatsApp Business Documents/Sent",
        "WhatsApp Business Images", "WhatsApp Business Video", ".Statuses"
    )

    private val OTHER_WATCH = listOf(
        "Android/media/org.telegram.messenger/Telegram/Telegram Documents",
        "Download", "Download/Telegram", "Download/Bluetooth", "Bluetooth"
    )

    fun whatsappDirs(): List<File> = WHATSAPP.map { File(root, it) }.filter { it.isDirectory }

    fun quickScanDirs(): List<File> = (WHATSAPP + OTHER).map { File(root, it) }.filter { it.isDirectory }

    fun watchDirs(): List<File> {
        val wa = WHATSAPP.flatMap { base -> WA_SUBFOLDERS.map { File(File(root, base), it) } }
        return (wa + OTHER_WATCH.map { File(root, it) }).filter { it.isDirectory }.distinctBy { it.absolutePath }
    }

    fun isWhatsAppPath(path: String) = path.lowercase(Locale.ROOT).contains("whatsapp")

    fun isMessengerPath(path: String): Boolean {
        val p = path.lowercase(Locale.ROOT)
        return "whatsapp" in p || "telegram" in p || "/bluetooth" in p
    }

    fun isSkipped(dir: File): Boolean {
        val p = dir.absolutePath
        return p.endsWith("/Android/data") || p.endsWith("/Android/obb")
    }
}
