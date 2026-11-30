package com.mobisafe.app.scanner

import android.content.Context
import com.mobisafe.app.cloud.CloudClient
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.ScanSummary
import com.mobisafe.app.model.Severity
import com.mobisafe.app.scanner.FileTypes.Kind
import com.mobisafe.app.util.Locations
import com.mobisafe.app.util.Prefs
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class FileScanner(private val ctx: Context, private val useCloud: Boolean = true) {

    private val sigs = SignatureDb.load(ctx)
    private val ignored = Prefs.ignored(ctx)

    private class Reasons {
        val items = mutableListOf<Pair<Severity, String>>()
        fun add(s: Severity, m: String) { if (items.none { it.second == m }) items.add(s to m) }
        val isEmpty: Boolean get() = items.isEmpty()
        val max: Severity get() = items.maxBy { it.first.rank }.first
        fun text(): String = items.sortedByDescending { it.first.rank }.joinToString("\n") { "• " + it.second }
    }

    /** Fingerprint of everything the scanner knows; when it changes, cached "clean" results are re-checked. */
    private val knowledgeVersion: String =
        "${sigs.size}-${com.mobisafe.app.cloud.RuleBook.get().version}-${com.mobisafe.app.cloud.BadHosts.count()}"

    /**
     * Walks folders and scans every file. Files unchanged since they were last found clean are skipped
     * (set [fullRescan] to check everything again).
     */
    fun scanTree(
        roots: List<File>,
        cancelled: AtomicBoolean,
        modifiedAfter: Long = 0L,
        fullRescan: Boolean = false,
        progress: (Int, String) -> Unit
    ): ScanSummary {
        val cache = ScanCache(ctx, knowledgeVersion)
        val seen = HashSet<String>()
        val stack = ArrayDeque<Pair<File, Int>>()
        roots.forEach { stack.addLast(it to 0) }
        val findings = mutableListOf<Finding>()
        var count = 0
        var lastProgress = 0L
        while (stack.isNotEmpty() && !cancelled.get()) {
            val (f, depth) = stack.removeLast()
            val canon = try { f.canonicalPath } catch (e: IOException) { continue }
            if (!seen.add(canon)) continue
            if (f.isDirectory) {
                if (depth > 15 || Locations.isSkipped(f)) continue
                f.listFiles()?.forEach { stack.addLast(it to depth + 1) }
            } else if (f.isFile) {
                count++
                val now = System.currentTimeMillis()
                if (now - lastProgress > 150) { // at most ~7 screen updates a second keeps the UI smooth
                    lastProgress = now
                    progress(count, f.name)
                }
                if (f.absolutePath in ignored) continue
                if (modifiedAfter > 0 && f.lastModified() < modifiedAfter) continue
                if (!fullRescan && cache.isKnownClean(f)) continue
                try {
                    val finding = scanFile(f)
                    if (finding == null) cache.markClean(f) else { cache.forget(f); findings.add(finding) }
                } catch (e: Exception) {
                    // unreadable file: skip
                }
                if (count % 500 == 0) cache.save()
            }
        }
        cache.save()
        progress(count, "")
        return ScanSummary(count, findings.sortedByDescending { it.severity.rank }, cancelled.get())
    }

    /** Checks one file. Returns null when nothing suspicious was found. */
    fun scanFile(
        file: File,
        displayName: String = file.name,
        fromMessenger: Boolean = Locations.isMessengerPath(file.absolutePath),
        showLocation: Boolean = true
    ): Finding? {
        if (!file.isFile || !file.canRead()) return null
        val size = file.length()
        if (size == 0L) return null

        val name = displayName
        val lower = name.lowercase(Locale.ROOT)
        val ext = NameRules.ext(lower)
        val kind = FileTypes.detect(FileTypes.readHead(file, 32))
        val fromWhatsApp = Locations.isWhatsAppPath(file.absolutePath)
        val source = if (fromWhatsApp) "WhatsApp" else "WhatsApp/Telegram"
        val r = Reasons()

        // 1. Known-virus signature
        val plainMedia = FileTypes.isMedia(kind) && ext in NameRules.MEDIA_EXT
        var sha: String? = null
        if (!plainMedia && size <= MAX_HASH_BYTES) {
            val h = FileTypes.sha256(file)
            sha = h
            if (h in sigs) r.add(Severity.CRITICAL, "Matches a known virus signature (SHA-256 ${h.take(12)}…)")
        }
        if (size <= 4096 && FileTypes.readText(file, 4096).contains(EICAR)) {
            r.add(Severity.CRITICAL, "EICAR antivirus test file (a harmless test 'virus' — detection is working)")
        }

        // 2. Name tricks
        if (name.contains('‮')) r.add(Severity.CRITICAL, "Name uses a hidden 'reverse text' character to fake its extension")
        NameRules.doubleExtension(lower)?.let { r.add(Severity.HIGH, it) }
        if (SPACES_TRICK.containsMatchIn(lower)) r.add(Severity.HIGH, "Many blank spaces hide the real file type at the end of the name")

        // 3. Android apps (APK) — the #1 way phones get hacked through WhatsApp in India
        val scam = NameRules.scamWordIn(lower)
        val zip = if (kind == Kind.ZIP) ArchiveInspector.inspectZip(file) else null
        val realApk = zip?.isApk == true
        if (realApk || ext in NameRules.APK_EXT) {
            if (fromMessenger) {
                r.add(Severity.HIGH, "Android app (APK) received on $source. Hackers send fake bank, KYC, RTO-challan, electricity-bill and wedding-invite apps this way to steal OTPs, SMS and bank details. Do NOT install it.")
            } else {
                r.add(Severity.MEDIUM, "Android app installer (APK). Only install apps from the Play Store.")
            }
            if (scam != null) r.add(Severity.CRITICAL, "Name contains \"$scam\" — typical of fake banking / government / invite apps that empty bank accounts")
            if (realApk && ext !in NameRules.APK_EXT) r.add(Severity.CRITICAL, "This is really an Android app disguised as a .$ext file")
        }

        // 4. Real type vs. extension
        when (kind) {
            Kind.EXE ->
                if (ext in NameRules.WIN_EXEC || ext == "sys") r.add(Severity.MEDIUM, WIN_MSG)
                else r.add(Severity.CRITICAL, "Hidden Windows program disguised as ${dot(ext)}")
            Kind.ELF, Kind.DEX -> r.add(Severity.HIGH, "Contains raw executable code — not a normal document, photo or video")
            Kind.ZIP -> if (!realApk && ext in NameRules.DECOY_EXT && ext !in NameRules.ZIP_BASED_OK)
                r.add(Severity.HIGH, "This is really a ZIP archive disguised as ${dot(ext)}")
            Kind.RAR, Kind.SEVEN_Z -> if (ext in NameRules.DECOY_EXT)
                r.add(Severity.HIGH, "This is really an archive disguised as ${dot(ext)}")
            else -> {}
        }
        if (kind != Kind.EXE && ext in NameRules.WIN_EXEC) r.add(Severity.MEDIUM, WIN_MSG)

        // 5. What is inside ZIP / RAR
        val archive = when {
            zip != null && !realApk -> zip
            kind == Kind.RAR || ext == "rar" -> ArchiveInspector.inspectRar(file)
            else -> null
        }
        if (archive != null) {
            if (archive.error != null) {
                r.add(Severity.LOW, "Couldn't look inside (${archive.error}). Open only if you trust the sender.")
            } else {
                if (archive.risky.isNotEmpty()) {
                    val apkInside = archive.risky.any { NameRules.ext(it) in NameRules.APK_EXT }
                    r.add(
                        if (apkInside && fromMessenger) Severity.CRITICAL else Severity.HIGH,
                        "Archive hides program file(s): ${archive.risky.joinToString()}"
                    )
                }
                if (archive.encrypted) r.add(Severity.MEDIUM, "Password-protected archive — its contents can't be checked. Malware is often sent like this with the password written in the chat.")
                if (archive.bomb) r.add(Severity.HIGH, "'Zip bomb': expands to a huge size and can freeze or fill up the phone")
                if (archive.hasMacro) r.add(Severity.MEDIUM, "Office file with macros (hidden code that can run when opened on a computer)")
                if (archive.nested.isNotEmpty() && fromMessenger) r.add(Severity.LOW, "Contains more archives inside: ${archive.nested.joinToString()}")
            }
        }
        if (kind == Kind.SEVEN_Z || ext == "7z") r.add(Severity.LOW, "7-Zip archive — Mobisafe can't look inside. Open only if you trust the sender.")

        // 6. Documents with hidden code
        if (ext in NameRules.MACRO_EXT) r.add(Severity.MEDIUM, "Office file type that carries macros (hidden code)")
        if (kind == Kind.OLE && FileTypes.readText(file, 8 * 1024 * 1024).contains(VBA_UTF16)) {
            r.add(Severity.MEDIUM, "Old-format Office file with macros (hidden code)")
        }
        if (kind == Kind.PDF) {
            val t = FileTypes.readText(file, 8 * 1024 * 1024)
            if (t.contains("/JavaScript") || PDF_JS.containsMatchIn(t)) r.add(Severity.MEDIUM, "PDF contains JavaScript code — normal bills and letters don't need it")
            if (t.contains("/Launch")) r.add(Severity.HIGH, "PDF tries to start another program")
            if (t.contains("/EmbeddedFile") && fromMessenger) r.add(Severity.LOW, "PDF has files hidden inside it")
        }

        // 7. Fake login / OTP pages and script images
        if (ext in setOf("html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml")) {
            val t = FileTypes.readText(file, 2 * 1024 * 1024).lowercase(Locale.ROOT)
            val asksSecret = listOf("password", "otp", "cvv", "mpin", "card number", "atm pin", "upi pin").any { it in t }
            if ("<form" in t && asksSecret) {
                r.add(Severity.HIGH, "Looks like a fake bank / login page that asks for passwords, OTP or card details. Never type them into a page received as a file.")
            } else if ("<script" in t && SCRIPT_TRICKS.any { it in t }) {
                r.add(Severity.MEDIUM, "Contains hidden script that can redirect you to a scam website")
            }
            if (ext == "svg" && "<script" in t) r.add(Severity.MEDIUM, "Image file with hidden script inside")
        }

        // 8. Ask Mobisafe Cloud about programs and archives that weren't already caught by a signature
        val program = ext in NameRules.APK_EXT || kind in setOf(Kind.ZIP, Kind.RAR, Kind.EXE, Kind.DEX, Kind.ELF) || ext in NameRules.WIN_EXEC
        val h = sha
        if (useCloud && program && h != null && h !in sigs && CloudClient.enabled(ctx)) {
            CloudClient.checkHashes(ctx, listOf(h))[h]?.let { name ->
                r.add(Severity.CRITICAL, "Mobisafe Cloud: known malware — $name")
            }
        }

        if (r.isEmpty) return null
        val where = if (showLocation) "\n\nLocation: ${file.parent}" else ""
        return Finding(
            id = file.absolutePath,
            title = name,
            detail = r.text() + where,
            severity = r.max,
            filePath = file.absolutePath,
            actions = listOf(
                Action(Action.Type.QUARANTINE_FILE, "Quarantine"),
                Action(Action.Type.DELETE_FILE, "Delete"),
                Action(Action.Type.IGNORE_FILE, "Ignore")
            )
        )
    }

    private fun dot(ext: String) = if (ext.isEmpty()) "a normal file" else ".$ext"

    companion object {
        private const val MAX_HASH_BYTES = 64L * 1024 * 1024
        private const val EICAR = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
        private const val WIN_MSG = "Windows program/script. It can't run on Android, but don't forward it or open it on a computer."
        private val VBA_UTF16 = "_VBA_PROJECT".toCharArray().joinToString("") { "$it\u0000" }
        private val PDF_JS = Regex("/JS\\s*[(<\\[]")
        private val SPACES_TRICK = Regex("\\s{6,}\\.[a-z0-9]{2,5}$")
        private val SCRIPT_TRICKS = listOf("eval(", "atob(", "unescape(", "document.write(", "window.location", "fromcharcode")
    }
}
