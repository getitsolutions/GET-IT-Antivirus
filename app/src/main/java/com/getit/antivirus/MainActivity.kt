package com.getit.antivirus

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.documentfile.provider.DocumentFile
import com.getit.antivirus.engine.ScanEngine
import java.util.concurrent.Executors

/** Minimal safe UI: the user chooses the folder; scans run locally and never delete files. */
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 32)
        }
        status = TextView(this).apply { textSize = 16f; text = "Mobisafe scans files you choose on this device. Findings are heuristic and do not guarantee safety." }
        val choose = Button(this).apply {
            text = "Choose folder to scan"
            setOnClickListener { startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), PICK_FOLDER) }
        }
        layout.addView(status)
        layout.addView(choose)
        setContentView(layout)
    }

    @Deprecated("Uses the compatible document-tree result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != PICK_FOLDER || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        runCatching { contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
        status.text = "Scanning selected folder…"
        worker.execute {
            val root = DocumentFile.fromTreeUri(this, uri)
            val report = root?.let { ScanEngine(contentResolver).scanTree(it) }
            ui.post {
                if (report == null) {
                    status.text = "Could not open the selected folder."
                } else {
                    val topFindings = report.results.flatMap { result -> result.findings.map { result.name to it } }
                        .take(20)
                    val summary = buildString {
                        append("Scan complete · ${report.scannedFiles} files · ${report.riskyFiles} files with medium-or-higher indicators")
                        if (report.limitReached) append(" · scan limit reached")
                        topFindings.forEach { (name, finding) -> append("\n\n${finding.severity}: $name\n${finding.message}") }
                        if (topFindings.isEmpty()) append("\n\nNo configured indicators found. This is not a guarantee that files are safe.")
                    }
                    status.text = summary
                }
            }
        }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object { private const val PICK_FOLDER = 41 }
}
