package com.mobisafe.app.alert

import com.mobisafe.app.cloud.RuleBook
import com.mobisafe.app.model.Severity
import java.util.Locale

/**
 * Checks the text of an incoming WhatsApp message for common Indian scam patterns:
 * APK links, fake bank/KYC links, link shorteners, OTP/PIN requests, prize / job / "digital arrest" scams.
 */
object MessageAnalyzer {

    data class Result(val severity: Severity, val reasons: List<String>)

    private val URL = Regex("""(?i)\b((?:https?://|www\.)[^\s<>"']+|[a-z0-9][a-z0-9.-]*\.(?:xyz|top|click|icu|buzz|rest|cyou|shop|online|site|live|club|vip|work|info|tk|ml|ga|cf|gq|link|app|in|com|net|org|me|co)(?:/[^\s<>"']*)?)""")
    private val IP_HOST = Regex("""^\d{1,3}(\.\d{1,3}){3}(:\d+)?$""")

    fun analyze(raw: String): Result? {
        val text = raw.lowercase(Locale.ROOT)
        val rb = RuleBook.get()
        val reasons = mutableListOf<Pair<Severity, String>>()

        // Apps sent in chat
        if (Regex("""\.(apk|apks|xapk)\b""").containsMatchIn(text) || "download this app" in text || "install this app" in text) {
            reasons.add(Severity.CRITICAL to "Asks you to download / install an app (.apk). Banks, RTO, electricity boards and the government never send apps on WhatsApp.")
        }

        // Links
        var hasLink = false
        var shortLink = false
        URL.findAll(text).forEach { m ->
            val host = hostOf(m.value) ?: return@forEach
            hasLink = true
            if (com.mobisafe.app.cloud.BadHosts.contains(host)) {
                reasons.add(Severity.CRITICAL to "Known phishing / malware website ($host) — listed in the Mobisafe threat feed")
            }
            when {
                host.startsWith("xn--") || host.contains(".xn--") ->
                    reasons.add(Severity.HIGH to "Link uses look-alike letters to copy a real website ($host)")
                IP_HOST.matches(host) ->
                    reasons.add(Severity.HIGH to "Link goes to a bare number address instead of a website name ($host)")
                host in rb.shorteners -> {
                    shortLink = true
                    reasons.add(Severity.MEDIUM to "Shortened link hides the real website ($host)")
                }
                else -> {
                    val brand = rb.brands.firstOrNull { host.replace("-", "").contains(it) }
                    val official = rb.official.any { host == it || host.endsWith(".$it") }
                    if (brand != null && !official) {
                        reasons.add(Severity.CRITICAL to "Fake look-alike website pretending to be \"$brand\" ($host)")
                    }
                    if (host.substringAfterLast('.') in rb.riskyTlds && !official) {
                        reasons.add(Severity.MEDIUM to "Link ends in .${host.substringAfterLast('.')} — a cheap web address scammers often use ($host)")
                    }
                }
            }
        }

        // Scam wording
        val hits = rb.phrases.filter { (_, words) -> words.any { it in text } }.map { it.first }
        hits.forEach { cat ->
            val sev = when {
                cat == "OTP / PIN request" -> Severity.HIGH
                cat == "remote-control request" -> Severity.HIGH
                cat == "police / legal threat" && ("video call" in text || "arrest" in text) -> Severity.HIGH
                hasLink -> Severity.HIGH
                hits.size >= 2 -> Severity.MEDIUM
                else -> Severity.LOW
            }
            reasons.add(sev to "Typical $cat scam wording")
        }
        if (shortLink && hits.isNotEmpty()) reasons.add(Severity.HIGH to "Hidden link combined with scam wording")

        if (reasons.isEmpty()) return null
        val max = reasons.maxBy { it.first.rank }.first
        if (max == Severity.LOW) return null
        return Result(max, reasons.sortedByDescending { it.first.rank }.map { it.second }.distinct())
    }

    /** All web links in a message, for the cloud link check. */
    fun links(raw: String): List<String> =
        URL.findAll(raw).map { it.value.trimEnd('.', ',', ')', ']') }.filter { hostOf(it) != null }.distinct().take(10).toList()

    private fun hostOf(url: String): String? {
        val noScheme = url.replace(Regex("^(?i)https?://"), "").removePrefix("www.")
        val host = noScheme.substringBefore('/').substringBefore('?').substringBefore('#')
            .substringAfter('@').trimEnd('.', ',', ')', ']')
        return host.takeIf { it.contains('.') }
    }
}
