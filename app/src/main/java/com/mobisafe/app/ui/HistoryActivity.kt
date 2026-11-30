package com.mobisafe.app.ui

import android.os.Bundle
import android.text.format.DateFormat
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.recyclerview.widget.LinearLayoutManager
import com.mobisafe.app.databinding.ActivityListBinding
import com.mobisafe.app.model.Finding
import com.mobisafe.app.util.HistoryLog
import java.util.Date

/** Everything Mobisafe found or blocked. */
class HistoryActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val b = ActivityListBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Threat history"
        b.progress.isVisible = false
        val adapter = FindingAdapter { _, _ -> }
        b.recycler.layoutManager = LinearLayoutManager(this)
        b.recycler.adapter = adapter
        val fmtD = DateFormat.getMediumDateFormat(this)
        val fmtT = DateFormat.getTimeFormat(this)
        val events = HistoryLog.all(this)
        adapter.submit(events.mapIndexed { i, e ->
            Finding("h$i", e.title, e.detail + "\n\n" + fmtD.format(Date(e.time)) + ", " + fmtT.format(Date(e.time)), e.severity)
        })
        b.txtHeader.text = if (events.isEmpty()) "Nothing found or blocked yet. ✓"
        else "${events.size} event(s) — newest first. Kept only on this phone."
    }
}
