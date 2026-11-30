package com.mobisafe.app.ui

import android.os.Bundle
import android.text.format.DateFormat
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.mobisafe.app.databinding.ActivityListBinding
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.Quarantine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Date

class QuarantineActivity : AppCompatActivity() {

    private lateinit var b: ActivityListBinding
    private lateinit var adapter: FindingAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityListBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Quarantine"
        adapter = FindingAdapter { f, a ->
            ActionHandler.handle(this, f, a) { removed ->
                if (removed) {
                    adapter.remove(f)
                    header()
                }
            }
        }
        b.recycler.layoutManager = LinearLayoutManager(this)
        b.recycler.adapter = adapter
        load()
    }

    private fun load() {
        b.progress.isVisible = true
        lifecycleScope.launch {
            val items = withContext(Dispatchers.IO) { Quarantine.list(applicationContext) }
            val fmt = DateFormat.getMediumDateFormat(this@QuarantineActivity)
            adapter.submit(items.sortedByDescending { it.time }.map { q ->
                Finding(
                    id = q.id,
                    title = q.name,
                    detail = q.reason + "\n\nOriginally in: ${q.originalPath}\nQuarantined: ${fmt.format(Date(q.time))}",
                    severity = try { Severity.valueOf(q.severity) } catch (e: Exception) { Severity.HIGH },
                    actions = listOf(
                        Action(Action.Type.DELETE_QUARANTINE, "Delete forever", q.id),
                        Action(Action.Type.RESTORE_QUARANTINE, "Restore", q.id)
                    )
                )
            })
            b.progress.isVisible = false
            header()
        }
    }

    private fun header() {
        b.txtHeader.text = if (adapter.itemCount == 0) "Quarantine is empty."
        else "${adapter.itemCount} file(s) locked away. They are scrambled and can't be opened or installed. Delete them forever when you're sure."
    }
}
