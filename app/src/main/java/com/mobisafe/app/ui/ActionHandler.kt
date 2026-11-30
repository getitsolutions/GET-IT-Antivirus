package com.mobisafe.app.ui

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding
import com.mobisafe.app.scanner.Quarantine
import com.mobisafe.app.util.Prefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** Runs the buttons shown on each finding. [done] gets true when the item should leave the list. */
object ActionHandler {

    fun handle(act: AppCompatActivity, f: Finding, a: Action, done: (Boolean) -> Unit) {
        when (a.type) {
            Action.Type.DELETE_FILE -> confirm(act, "Delete file?", "\"${f.title}\" will be permanently deleted.", "Delete") {
                val ok = f.filePath?.let { File(it).delete() } ?: false
                toast(act, if (ok) "Deleted" else "Couldn't delete — try Quarantine, or delete it from WhatsApp")
                done(ok)
            }
            Action.Type.QUARANTINE_FILE -> act.lifecycleScope.launch {
                val path = f.filePath ?: return@launch
                val ok = withContext(Dispatchers.IO) { Quarantine.add(act.applicationContext, File(path), f.detail, f.severity) }
                toast(act, if (ok) "Moved to quarantine — it can't be opened now" else "Couldn't quarantine this file")
                done(ok)
            }
            Action.Type.IGNORE_FILE -> confirm(act, "Ignore this file?", "Only do this if you are sure \"${f.title}\" is safe. It won't be reported again.", "Ignore") {
                f.filePath?.let { Prefs.addIgnored(act, it) }
                done(true)
            }
            Action.Type.UNINSTALL_APP -> {
                start(act, Intent(Intent.ACTION_DELETE, Uri.parse("package:${a.arg}")))
                done(false)
            }
            Action.Type.APP_INFO -> {
                start(act, Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${a.arg}")))
                done(false)
            }
            Action.Type.OPEN_SETTINGS -> {
                if (!start(act, Intent(a.arg))) start(act, Intent(Settings.ACTION_SETTINGS))
                done(false)
            }
            Action.Type.OPEN_APP -> {
                val i = a.arg?.let { act.packageManager.getLaunchIntentForPackage(it) }
                if (i == null) toast(act, "App not found") else start(act, i)
                done(false)
            }
            Action.Type.RESTORE_QUARANTINE -> confirm(act, "Restore file?", "Restore \"${f.title}\" only if you are sure it is safe.", "Restore") {
                act.lifecycleScope.launch {
                    val ok = withContext(Dispatchers.IO) { Quarantine.restore(act.applicationContext, a.arg ?: "") }
                    toast(act, if (ok) "Restored to its original folder" else "Couldn't restore")
                    done(ok)
                }
            }
            Action.Type.DELETE_QUARANTINE -> confirm(act, "Delete forever?", "\"${f.title}\" will be permanently removed.", "Delete") {
                act.lifecycleScope.launch {
                    val ok = withContext(Dispatchers.IO) { Quarantine.delete(act.applicationContext, a.arg ?: "") }
                    done(ok)
                }
            }
        }
    }

    private fun confirm(act: AppCompatActivity, title: String, msg: String, yes: String, onYes: () -> Unit) {
        MaterialAlertDialogBuilder(act)
            .setTitle(title)
            .setMessage(msg)
            .setPositiveButton(yes) { _, _ -> onYes() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun start(act: AppCompatActivity, i: Intent): Boolean = try {
        act.startActivity(i); true
    } catch (e: ActivityNotFoundException) {
        false
    } catch (e: SecurityException) {
        false
    }

    private fun toast(act: AppCompatActivity, msg: String) = Toast.makeText(act, msg, Toast.LENGTH_SHORT).show()
}
