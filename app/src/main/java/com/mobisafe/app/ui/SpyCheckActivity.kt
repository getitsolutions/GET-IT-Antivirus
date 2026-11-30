package com.mobisafe.app.ui

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.mobisafe.app.databinding.ActivityListBinding
import com.mobisafe.app.model.Severity
import com.mobisafe.app.spy.SpyDetector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Spying, screen mirroring, WhatsApp hacking and bank-safety check. Refreshes every time you come back. */
class SpyCheckActivity : AppCompatActivity() {

    private lateinit var b: ActivityListBinding
    private lateinit var adapter: FindingAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityListBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Spy, WhatsApp & bank safety"
        adapter = FindingAdapter { f, a -> ActionHandler.handle(this, f, a) { } }
        b.recycler.layoutManager = LinearLayoutManager(this)
        b.recycler.adapter = adapter
    }

    override fun onResume() {
        super.onResume()
        run()
    }

    private fun run() {
        b.progress.isVisible = true
        b.txtHeader.text = "Checking apps, WhatsApp and phone settings…"
        lifecycleScope.launch {
            val list = withContext(Dispatchers.IO) { SpyDetector(applicationContext, useCloud = true).run() }
            b.progress.isVisible = false
            adapter.submit(list)
            val serious = list.count { it.severity.rank >= Severity.MEDIUM.rank }
            com.mobisafe.app.util.Prefs.setSpyIssues(applicationContext, list.count { it.severity.rank >= Severity.HIGH.rank })
            b.txtHeader.text = if (serious == 0)
                "✓ No signs of spying, screen mirroring or bank-data theft found. Follow the WhatsApp tips below to stay safe."
            else
                "$serious problem(s) need attention. Fix the red ones first (Uninstall / settings button), then come back — this list refreshes."
        }
    }
}
