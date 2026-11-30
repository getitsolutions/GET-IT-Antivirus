package com.mobisafe.app.util

import android.app.ActivityManager
import android.content.Context
import android.os.Environment
import android.os.StatFs
import java.io.File
import java.util.Locale

/** RAM, storage and WhatsApp media size for the live dashboard. */
object DeviceStats {
    data class Usage(val used: Long, val total: Long) {
        val percent: Int get() = if (total <= 0) 0 else ((used * 100) / total).toInt()
    }

    fun ram(c: Context): Usage {
        val am = c.getSystemService(ActivityManager::class.java) ?: return Usage(0, 0)
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        return Usage(mi.totalMem - mi.availMem, mi.totalMem)
    }

    fun lowMemory(c: Context): Boolean {
        val am = c.getSystemService(ActivityManager::class.java) ?: return false
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        return mi.lowMemory
    }

    fun storage(): Usage {
        return try {
            val s = StatFs(Environment.getDataDirectory().path)
            Usage(s.totalBytes - s.availableBytes, s.totalBytes)
        } catch (e: Exception) {
            Usage(0, 0)
        }
    }

    /** Total size of WhatsApp's media folders (slow on big folders — call off the main thread). */
    fun whatsappMediaBytes(): Long {
        var total = 0L
        val stack = ArrayDeque<File>()
        Locations.whatsappDirs().forEach { stack.addLast(it) }
        var guard = 0
        while (stack.isNotEmpty() && guard < 200_000) {
            val f = stack.removeLast()
            guard++
            if (f.isDirectory) f.listFiles()?.forEach { stack.addLast(it) } else total += f.length()
        }
        return total
    }

    fun human(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val units = listOf("KB", "MB", "GB", "TB")
        var v = bytes / 1024.0
        var i = 0
        while (v >= 1024 && i < units.size - 1) { v /= 1024; i++ }
        return String.format(Locale.US, if (v >= 100) "%.0f %s" else "%.1f %s", v, units[i])
    }
}
