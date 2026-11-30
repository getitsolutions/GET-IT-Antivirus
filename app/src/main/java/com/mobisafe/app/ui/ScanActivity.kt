package com.mobisafe.app.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.IntentCompat
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.mobisafe.app.databinding.ActivityScanBinding
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.FileScanner
import com.mobisafe.app.util.Locations
import com.mobisafe.app.util.Prefs
import com.mobisafe.app.util.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.atomic.AtomicBoolean

class ScanActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_MODE = "mode"
        const val MODE_WHATSAPP = "whatsapp"
        const val MODE_QUICK = "quick"
        const val MODE_FULL = "full"
    }

    private lateinit var b: ActivityScanBinding
    private lateinit var adapter: FindingAdapter
    private val cancelled = AtomicBoolean(false)
    private var finished = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityScanBinding.inflate(layoutInflater)
        setContentView(b.root)

        adapter = FindingAdapter { f, a ->
            ActionHandler.handle(this, f, a) { removed ->
                if (removed) {
                    adapter.remove(f)
                    updateRemoveAll()
                    if (adapter.itemCount == 0) b.txtSummary.text = "All problems handled. ✓"
                }
            }
        }
        b.recycler.layoutManager = LinearLayoutManager(this)
        b.recycler.adapter = adapter
        b.btnStop.setOnClickListener { if (finished) finish() else cancelled.set(true) }
        b.btnRemoveAll.setOnClickListener { removeAll() }

        if (intent.action == Intent.ACTION_SEND &&
            IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java) == null &&
            !intent.getStringExtra(Intent.EXTRA_TEXT).isNullOrBlank()
        ) {
            startActivity(Intent(this, LinkCheckActivity::class.java).putExtra(Intent.EXTRA_TEXT, intent.getStringExtra(Intent.EXTRA_TEXT)))
            finish()
            return
        }
        val shared: Uri? = if (intent.action == Intent.ACTION_SEND)
            IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
        else intent.data

        if (shared != null) scanSingle(shared) else scanFolders(intent.getStringExtra(EXTRA_MODE) ?: MODE_WHATSAPP)
    }

    override fun onDestroy() {
        cancelled.set(true)
        super.onDestroy()
    }

    private fun scanFolders(mode: String) {
        if (!Storage.hasAccess(this)) {
            Toast.makeText(this, "Open Mobisafe and allow file access first", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        val roots = when (mode) {
            MODE_FULL -> listOf(Locations.root)
            MODE_QUICK -> Locations.quickScanDirs()
            else -> Locations.whatsappDirs()
        }
        title = when (mode) {
            MODE_FULL -> "Full phone scan"
            MODE_QUICK -> "Quick scan"
            else -> "WhatsApp scan"
        }
        if (roots.isEmpty()) {
            done(if (mode == MODE_WHATSAPP) "No WhatsApp folders found on this phone." else "No folders to scan were found.")
            return
        }
        b.txtProgress.text = "Starting…"
        lifecycleScope.launch {
            val summary = withContext(Dispatchers.IO) {
                FileScanner(applicationContext).scanTree(roots, cancelled) { n, name ->
                    runOnUiThread { if (!isFinishing) b.txtProgress.text = "Checked $n files…\n$name" }
                }
            }
            adapter.submit(summary.findings)
            updateRemoveAll()
            com.mobisafe.app.cloud.Stats.add(applicationContext, com.mobisafe.app.cloud.Stats.SCAN)
            val threats = summary.findings.count { it.severity.rank >= Severity.MEDIUM.rank }
            val head = if (summary.cancelled) "Stopped. " else "Scan complete. "
            val tail = if (summary.findings.isEmpty()) "no threats found. ✓"
            else "$threats threat(s) and ${summary.findings.size - threats} low-risk note(s). Quarantine or delete the red and orange ones."
            val msg = "$head${summary.filesScanned} files checked — $tail"
            val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date())
            Prefs.setLastScan(applicationContext, "Last scan ($title, $time): $msg")
            if (threats > 0) com.mobisafe.app.util.HistoryLog.add(applicationContext, "$title found $threats threat(s)",
                summary.findings.take(5).joinToString("\n") { "• " + it.title }, summary.findings.first().severity)
            done(msg)
        }
    }

    private fun scanSingle(uri: Uri) {
        title = "Check a file"
        b.txtProgress.text = "Checking the file…"
        lifecycleScope.launch {
            val (name, finding, error) = withContext(Dispatchers.IO) { scanUriBlocking(uri) }
            when {
                error != null -> done("Couldn't check \"$name\": $error")
                finding == null -> done(
                    "✓ No threats found in \"$name\".\n\nNo scanner can promise a file is 100% safe — only open files from people you trust, and never install apps sent on WhatsApp."
                )
                else -> {
                    adapter.submit(
                        listOf(
                            finding.copy(
                                actions = emptyList(),
                                detail = finding.detail + "\n\nWhat to do: DON'T open or install it. In WhatsApp, long-press the message › Delete, and warn the sender — their phone may be hacked."
                            )
                        )
                    )
                    done("⚠ Danger found in \"$name\"")
                }
            }
        }
    }

    private fun scanUriBlocking(uri: Uri): Triple<String, Finding?, String?> {
        val name = displayName(uri) ?: uri.lastPathSegment ?: "file"
        val dir = File(cacheDir, "incoming").apply { mkdirs() }
        val tmp = File(dir, name.replace(Regex("[\\\\/:*?\"<>|]"), "_"))
        return try {
            val input = contentResolver.openInputStream(uri) ?: return Triple(name, null, "couldn't open it")
            input.use { i -> tmp.outputStream().use { o -> i.copyTo(o) } }
            Triple(name, FileScanner(applicationContext).scanFile(tmp, name, fromMessenger = true, showLocation = false), null)
        } catch (e: Exception) {
            Triple(name, null, e.message ?: "read error")
        } finally {
            tmp.delete()
        }
    }

    private fun displayName(uri: Uri): String? = try {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (e: Exception) {
        null
    }

    /** Threats (medium and above) that are files on the phone and can be removed. */
    private fun removable() = adapter.all().filter { it.filePath != null && it.severity.rank >= Severity.MEDIUM.rank && it.actions.isNotEmpty() }

    private fun updateRemoveAll() {
        val n = removable().size
        b.btnRemoveAll.isVisible = n > 0
        b.btnRemoveAll.text = "Remove all threats ($n)"
    }

    private fun removeAll() {
        val list = removable()
        if (list.isEmpty()) return
        val delete = Prefs.autoDelete(this)
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle("Remove ${list.size} dangerous file(s)?")
            .setMessage(if (delete) "They will be permanently deleted." else "They will be moved to quarantine (you can restore them later).")
            .setPositiveButton("Remove all") { _, _ ->
                lifecycleScope.launch {
                    val removed = withContext(Dispatchers.IO) {
                        list.filter { f ->
                            val file = File(f.filePath!!)
                            if (delete) file.delete() else com.mobisafe.app.scanner.Quarantine.add(applicationContext, file, f.detail, f.severity)
                        }
                    }
                    removed.forEach { adapter.remove(it) }
                    Toast.makeText(this@ScanActivity, "Removed ${removed.size} of ${list.size}", Toast.LENGTH_LONG).show()
                    if (removed.isNotEmpty()) com.mobisafe.app.util.HistoryLog.add(applicationContext, "Removed ${removed.size} threat(s) after a scan",
                        removed.take(5).joinToString("\n") { "• " + it.title }, removed.first().severity)
                    updateRemoveAll()
                    if (adapter.itemCount == 0) b.txtSummary.text = "All problems handled. ✓"
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun done(msg: String) {
        finished = true
        b.progress.isVisible = false
        b.txtProgress.isVisible = false
        b.txtSummary.text = msg
        b.btnStop.text = "Done"
    }
}
