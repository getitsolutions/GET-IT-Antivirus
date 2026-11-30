package com.getit.antivirus.engine

import android.content.ContentResolver
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.io.BufferedInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream

/**
 * Local, user-initiated file scanning engine. It does not upload, delete, or quarantine files.
 * Findings are heuristic indicators, not a guarantee that a file is malware-free.
 */
class ScanEngine(
    private val resolver: ContentResolver,
    private val knownBadSha256: Set<String> = emptySet(),
    private val limits: Limits = Limits()
) {
    data class Limits(
        val maxFiles: Int = 2_000,
        val maxDepth: Int = 20,
        val maxFileBytes: Long = 100L * 1024 * 1024,
        val maxArchiveEntries: Int = 1_000,
        val maxArchiveExpandedBytes: Long = 50L * 1024 * 1024
    )

    enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

    data class Finding(val severity: Severity, val code: String, val message: String)
    data class FileResult(
        val name: String,
        val uri: Uri,
        val bytes: Long?,
        val sha256: String?,
        val findings: List<Finding>,
        val skippedReason: String? = null
    )
    data class ScanReport(
        val scannedFiles: Int,
        val results: List<FileResult>,
        val limitReached: Boolean
    ) {
        val findings: List<Finding> get() = results.flatMap { it.findings }
        val riskyFiles: Int get() = results.count { it.findings.any { f -> f.severity >= Severity.MEDIUM } }
    }

    fun scanTree(treeUri: Uri): ScanReport {
        val root = DocumentFile.fromTreeUri(resolver.contextOrNull(), treeUri)
        // ContentResolver does not expose its Context; callers should use scanTree(context, uri).
        return ScanReport(0, emptyList(), root == null)
    }

    /** Scan a SAF-selected directory. Traversal is bounded by [Limits]. */
    fun scanTree(root: DocumentFile): ScanReport {
        val output = mutableListOf<FileResult>()
        val queue = ArrayDeque<Pair<DocumentFile, Int>>()
        queue.add(root to 0)
        var limitReached = false
        while (queue.isNotEmpty()) {
            val (node, depth) = queue.removeFirst()
            if (node.isDirectory) {
                if (depth >= limits.maxDepth) {
                    output += FileResult(node.name ?: "(folder)", node.uri, null, null,
                        listOf(Finding(Severity.LOW, "DEPTH_LIMIT", "Folder depth limit reached; remaining content was not inspected.")))
                    continue
                }
                node.listFiles().forEach { child ->
                    if (output.size + queue.size >= limits.maxFiles) {
                        limitReached = true
                        return@forEach
                    }
                    queue.add(child to depth + 1)
                }
            } else if (node.isFile) {
                if (output.size >= limits.maxFiles) {
                    limitReached = true
                    break
                }
                output += scanFile(node.uri, node.name ?: "(unnamed file)", node.length().takeIf { it >= 0 })
            }
        }
        return ScanReport(output.size, output, limitReached)
    }

    fun scanFile(uri: Uri, displayName: String, reportedSize: Long? = null): FileResult {
        val findings = mutableListOf<Finding>()
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        var eicarSeen = false
        val needle = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".toByteArray(Charsets.US_ASCII)
        var tail = ByteArray(0)
        try {
            val stream = resolver.openInputStream(uri) ?: throw IllegalStateException("Could not open file")
            stream.use { input ->
                val buffer = ByteArray(32 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > limits.maxFileBytes) {
                        findings += Finding(Severity.MEDIUM, "SIZE_LIMIT", "File exceeds the configured scan limit; only the initial portion was hashed.")
                        break
                    }
                    digest.update(buffer, 0, count)
                    if (!eicarSeen) {
                        val window = tail + buffer.copyOf(count)
                        eicarSeen = window.indexOfSubsequence(needle) >= 0
                        tail = window.takeLast((needle.size - 1).coerceAtLeast(0)).toByteArray()
                    }
                }
            }
        } catch (e: Exception) {
            return FileResult(displayName, uri, reportedSize, null,
                listOf(Finding(Severity.LOW, "READ_ERROR", "Could not inspect this file: ${e.message ?: "access denied"}")))
        }
        val sha256 = digest.digest().toHex()
        val lowerName = displayName.lowercase(Locale.ROOT)
        if (eicarSeen) findings += Finding(Severity.CRITICAL, "EICAR_TEST", "EICAR antivirus test string detected (a harmless test signature).")
        if (sha256 in knownBadSha256) findings += Finding(Severity.CRITICAL, "HASH_MATCH", "SHA-256 matches a locally imported detection signature.")
        if (hasDoubleExtension(lowerName)) findings += Finding(Severity.MEDIUM, "DOUBLE_EXTENSION", "Filename has a potentially deceptive executable or script extension.")

        val prefix = readPrefix(uri, 16)
        if (prefix != null) {
            val apkMagic = prefix.size >= 4 && prefix[0] == 0x50.toByte() && prefix[1] == 0x4b.toByte()
            val looksLikeApk = lowerName.endsWith(".apk")
            if (apkMagic && !looksLikeApk) findings += Finding(Severity.HIGH, "APK_MIMIC", "ZIP/APK-like file uses a different extension. Inspect before opening.")
            if (!apkMagic && looksLikeApk) findings += Finding(Severity.LOW, "APK_FORMAT", "File is named .apk but does not begin with the usual ZIP signature.")
        }
        if (lowerName.endsWith(".zip") || lowerName.endsWith(".apk")) {
            inspectZip(uri, findings)
        }
        return FileResult(displayName, uri, reportedSize ?: total, sha256, findings.distinctBy { it.code })
    }

    private fun inspectZip(uri: Uri, findings: MutableList<Finding>) {
        try {
            val input = resolver.openInputStream(uri) ?: return
            ZipInputStream(BufferedInputStream(input)).use { zip ->
                var entries = 0
                var expanded = 0L
                while (entries < limits.maxArchiveEntries) {
                    val entry = zip.nextEntry ?: break
                    entries++
                    val name = entry.name.lowercase(Locale.ROOT)
                    if (name.endsWith(".apk") || name.endsWith(".exe") || name.endsWith(".scr") || name.endsWith(".bat") || name.endsWith(".js")) {
                        findings += Finding(Severity.HIGH, "ARCHIVE_EXECUTABLE", "Archive contains a potentially executable or script file: ${entry.name.take(120)}")
                    }
                    val buffer = ByteArray(8 * 1024)
                    while (true) {
                        val n = zip.read(buffer)
                        if (n < 0) break
                        expanded += n
                        if (expanded > limits.maxArchiveExpandedBytes) {
                            findings += Finding(Severity.MEDIUM, "ARCHIVE_LIMIT", "Archive inspection stopped at the expanded-size safety limit.")
                            return
                        }
                    }
                }
                if (entries >= limits.maxArchiveEntries) findings += Finding(Severity.LOW, "ARCHIVE_ENTRY_LIMIT", "Archive entry limit reached; some contents may not have been inspected.")
            }
        } catch (_: Exception) {
            findings += Finding(Severity.LOW, "ARCHIVE_READ_ERROR", "Archive could not be fully inspected; it may be damaged, encrypted, or unsupported.")
        }
    }

    private fun readPrefix(uri: Uri, count: Int): ByteArray? = try {
        resolver.openInputStream(uri)?.use { it.readNBytes(count) }
    } catch (_: Exception) { null }

    private fun hasDoubleExtension(name: String): Boolean {
        val suspicious = listOf(".apk", ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".sh")
        return suspicious.any { ext -> name.removeSuffix(ext).let { base -> base.substringBeforeLast('.', "") != "" && base.substringAfterLast('.', "").length > 0 } }
    }

    private fun ByteArray.indexOfSubsequence(needle: ByteArray): Int {
        if (needle.isEmpty() || size < needle.size) return -1
        for (i in 0..size - needle.size) {
            var match = true
            for (j in needle.indices) if (this[i + j] != needle[j]) { match = false; break }
            if (match) return i
        }
        return -1
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    companion object {
        private const val EICAR = ""

        /** Parse one SHA-256 hash per line; comments and CSV-like rows are accepted. */
        fun parseHashList(text: String): Set<String> = text.lineSequence()
            .map { it.trim().substringBefore(',').lowercase(Locale.ROOT) }
            .filter { it.matches(Regex("[a-f0-9]{64}")) }
            .toSet()
    }
}

private fun ContentResolver.contextOrNull() = null
