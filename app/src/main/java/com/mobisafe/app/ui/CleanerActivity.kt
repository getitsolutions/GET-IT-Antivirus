package com.mobisafe.app.ui

import android.os.Bundle
import android.widget.CheckBox
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.mobisafe.app.databinding.ActivityCleanerBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.util.Cleaner
import com.mobisafe.app.util.DeviceStats
import com.mobisafe.app.util.HistoryLog
import com.mobisafe.app.util.Storage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Clean memory: free RAM and remove junk files (you choose what goes). */
class CleanerActivity : AppCompatActivity() {

    private lateinit var b: ActivityCleanerBinding
    private var categories: List<Cleaner.Category> = emptyList()
    private val boxes = mutableListOf<Pair<CheckBox, Cleaner.Category>>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityCleanerBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Clean memory"
        b.btnFreeRam.setOnClickListener { freeRam() }
        b.btnClean.setOnClickListener { confirmClean() }
        showRam()
        findJunk()
    }

    private fun showRam() {
        val r = DeviceStats.ram(this)
        b.txtRamNow.text = "RAM in use: ${r.percent}% (${DeviceStats.human(r.used)} of ${DeviceStats.human(r.total)})"
        b.progressRam.setProgressCompat(r.percent, true)
        val st = DeviceStats.storage()
        b.txtStorageNow.text = "Storage used: ${st.percent}% (${DeviceStats.human(st.used)} of ${DeviceStats.human(st.total)})"
        b.progressStorage.setProgressCompat(st.percent, true)
    }

    private fun freeRam() {
        b.btnFreeRam.isEnabled = false
        b.txtRamResult.text = "Closing background apps…"
        lifecycleScope.launch {
            val freed = withContext(Dispatchers.IO) { Cleaner.freeRam(applicationContext) }
            b.btnFreeRam.isEnabled = true
            showRam()
            b.txtRamResult.text = if (freed > 10L * 1024 * 1024) "Freed ${DeviceStats.human(freed)} of RAM. ✓"
            else "RAM is already in good shape. Android manages memory itself, so there was little to free."
        }
    }

    private fun findJunk() {
        if (!Storage.hasAccess(this)) {
            b.txtJunkTotal.text = "Allow file access in Tools and settings to clean junk files."
            b.btnClean.isVisible = false
            b.progress.isVisible = false
            return
        }
        b.progress.isVisible = true
        b.txtJunkTotal.text = "Looking for junk…"
        lifecycleScope.launch {
            categories = withContext(Dispatchers.IO) { Cleaner.findJunk(applicationContext) }
            b.progress.isVisible = false
            b.listJunk.removeAllViews()
            boxes.clear()
            for (cat in categories) {
                val cb = CheckBox(this@CleanerActivity).apply {
                    text = "${cat.title} — ${DeviceStats.human(cat.bytes)}\n${cat.description}"
                    isChecked = cat.checkedByDefault
                    setPadding(0, 12, 0, 12)
                    setOnCheckedChangeListener { _, _ -> updateTotal() }
                }
                b.listJunk.addView(cb)
                boxes.add(cb to cat)
            }
            updateTotal()
        }
    }

    private fun updateTotal() {
        val chosen = boxes.filter { it.first.isChecked }.map { it.second }
        val total = chosen.sumOf { it.bytes }
        b.txtJunkTotal.text = if (categories.isEmpty()) "No junk found. Your storage is clean. ✓"
        else "Selected: ${DeviceStats.human(total)} can be freed"
        b.btnClean.isVisible = categories.isNotEmpty()
        b.btnClean.isEnabled = chosen.isNotEmpty()
        b.btnClean.text = "Clean ${DeviceStats.human(total)}"
    }

    private fun confirmClean() {
        val chosen = boxes.filter { it.first.isChecked }.map { it.second }
        if (chosen.isEmpty()) return
        MaterialAlertDialogBuilder(this)
            .setTitle("Delete selected junk?")
            .setMessage(chosen.joinToString("\n") { "• ${it.title} (${DeviceStats.human(it.bytes)})" } + "\n\nThese files are deleted permanently. Photos, videos and chats are not touched.")
            .setPositiveButton("Clean") { _, _ ->
                b.progress.isVisible = true
                b.btnClean.isEnabled = false
                lifecycleScope.launch {
                    val (n, bytes) = withContext(Dispatchers.IO) { Cleaner.clean(applicationContext, chosen) }
                    HistoryLog.add(applicationContext, "Cleaned ${DeviceStats.human(bytes)} of junk", "$n file(s) removed.", Severity.INFO)
                    b.txtCleanResult.text = "Done: removed $n file(s) and freed ${DeviceStats.human(bytes)}. ✓"
                    showRam()
                    findJunk()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }
}
