package com.mobisafe.app.util

import android.content.Context
import android.content.Intent
import android.os.Build
import com.mobisafe.app.BuildConfig
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Saves the details if Mobisafe ever crashes, so the user can send a problem report with one tap. */
object CrashReporter {
    private const val FILE = "last_crash.txt"

    fun install(c: Context) {
        val app = c.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                val sw = StringWriter()
                error.printStackTrace(PrintWriter(sw))
                File(app.filesDir, FILE).writeText(
                    "Time: " + SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date()) +
                        "\nThread: ${thread.name}\n\n" + sw.toString().take(12_000)
                )
            } catch (e: Exception) { }
            previous?.uncaughtException(thread, error)
        }
    }

    fun hasCrash(c: Context) = File(c.filesDir, FILE).exists()

    fun clear(c: Context) { File(c.filesDir, FILE).delete() }

    /** A plain-text report: app version, phone model, Android version, settings and the last crash (no personal data). */
    fun report(c: Context): String {
        val crash = File(c.filesDir, FILE).takeIf { it.exists() }?.readText() ?: "No crash recorded."
        return buildString {
            append("Mobisafe problem report\n")
            append("App version: ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})\n")
            append("Phone: ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})\n")
            append("File access: ${Storage.hasAccess(c)}, live protection: ${Prefs.realtime(c)}, ")
            append("WhatsApp alarm: ${Prefs.messageGuard(c)}, cloud: ${Prefs.cloudEnabled(c)}\n")
            append("Cloud status: ${Prefs.cloudStatus(c) ?: "-"}\n")
            append("Last scan: ${Prefs.lastScan(c) ?: "-"}\n\n")
            append("What went wrong (please describe): \n\n")
            append("---- last crash ----\n$crash\n")
        }
    }

    fun shareIntent(c: Context): Intent = Intent.createChooser(
        Intent(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_SUBJECT, "Mobisafe problem report")
            .putExtra(Intent.EXTRA_TEXT, report(c)),
        "Send problem report"
    )
}
