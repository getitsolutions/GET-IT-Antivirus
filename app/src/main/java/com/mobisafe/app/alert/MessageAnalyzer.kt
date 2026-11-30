package com.mobisafe.app.alert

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

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "tiny.cc",
        "s.id", "goo.su", "ow.ly", "rebrand.ly", "bitly.ws", "v.gd", "shorturl.gg", "t.co", "lnkd.in", "surl.li", "tinu.be"
    )
    private val RISKY_TLDS = setOf("xyz", "top", "click", "icu", "buzz", "rest", "cyou", "shop", "live", "club", "vip", "work", "tk", "ml", "ga", "cf", "gq", "link")
    private val BRANDS = listOf(
        "sbi", "yono", "hdfc", "icici", "axis", "kotak", "pnb", "bankofbaroda", "canara", "paytm", "phonepe",
        "gpay", "googlepay", "bhim", "npci", "kyc", "uidai", "aadhaar", "aadhar", "incometax", "parivahan",
        "echallan", "epfo", "uppcl", "bescom", "indiapost", "lic", "whatsapp", "amazon", "flipkart"
    )
    /** Real domains — a link ending with one of these is not treated as a look-alike. */
    private val OFFICIAL = listOf(
        "sbi.co.in", "onlinesbi.sbi", "sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
        "pnbindia.in", "bankofbaroda.in", "canarabank.com", "paytm.com", "phonepe.com", "npci.org.in",
        "bhimupi.org.in", "gov.in", "nic.in", "uidai.gov.in", "epfindia.gov.in", "licindia.in", "indiapost.gov.in",
        "whatsapp.com", "whatsapp.net", "wa.me", "amazon.in", "amazon.com", "flipkart.com", "google.com",
        "youtube.com", "youtu.be", "instagram.com", "facebook.com"
    )

    private val CATEGORIES: List<Pair<String, List<String>>> = listOf(
        "bank / KYC threat" to listOf(
            "kyc", "account will be blocked", "account blocked", "account suspended", "account band", "khata band",
            "pan card update", "pan update", "aadhaar link", "aadhar link", "card blocked", "net banking blocked",
            "reward points", "redeem points", "credit card limit", "केवाईसी", "खाता बंद", "पैन कार्ड"
        ),
        "OTP / PIN request" to listOf(
            "share otp", "send otp", "tell otp", "otp bata", "otp bhej", "6 digit code", "6-digit code", "verification code",
            "upi pin", "enter pin to receive", "mpin", "cvv", "ओटीपी", "पिन"
        ),
        "prize / lottery" to listOf(
            "you have won", "you won", "lottery", "kbc", "lucky draw", "jackpot", "cash prize", "claim your prize",
            "inaam", "लॉटरी", "इनाम", "free recharge", "gift card"
        ),
        "fake job / task" to listOf(
            "part time job", "part-time job", "work from home", "like youtube videos", "like videos and earn",
            "daily income", "earn rs", "earn ₹", "task based", "prepaid task", "telegram task", "salary per day"
        ),
        "police / legal threat" to listOf(
            "digital arrest", "cbi", "narcotics", "customs", "drugs found", "arrest warrant", "cyber cell",
            "court notice", "fedex parcel", "parcel seized", "money laundering", "गिरफ्तार"
        ),
        "bill / challan threat" to listOf(
            "electricity will be disconnected", "power will be cut", "bijli kat", "bijli connection", "electricity bill update",
            "light bill", "challan pending", "e-challan", "बिजली", "चालान", "sim will be blocked", "sim block"
        ),
        "remote-control request" to listOf(
            "anydesk", "teamviewer", "quick support", "quicksupport", "rustdesk", "airdroid", "screen share", "screen sharing"
        ),
        "investment scam" to listOf(
            "double your money", "guaranteed return", "guaranteed profit", "100% profit", "crypto profit",
            "stock tips", "ipo allotment", "trading group", "vip group"
        ),
        "fake customer care / refund" to listOf(
            "customer care", "customer support", "refund", "cashback", "wrong transaction", "sent by mistake"
        )
    )

    fun analyze(raw: String): Result? {
        val text = raw.lowercase(Locale.ROOT)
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
            when {
                host.startsWith("xn--") || host.contains(".xn--") ->
                    reasons.add(Severity.HIGH to "Link uses look-alike letters to copy a real website ($host)")
                IP_HOST.matches(host) ->
                    reasons.add(Severity.HIGH to "Link goes to a bare number address instead of a website name ($host)")
                host in SHORTENERS -> {
                    shortLink = true
                    reasons.add(Severity.MEDIUM to "Shortened link hides the real website ($host)")
                }
                else -> {
                    val brand = BRANDS.firstOrNull { host.replace("-", "").contains(it) }
                    val official = OFFICIAL.any { host == it || host.endsWith(".$it") }
                    if (brand != null && !official) {
                        reasons.add(Severity.CRITICAL to "Fake look-alike website pretending to be \"$brand\" ($host)")
                    }
                    if (host.substringAfterLast('.') in RISKY_TLDS && !official) {
                        reasons.add(Severity.MEDIUM to "Link ends in .${host.substringAfterLast('.')} — a cheap web address scammers often use ($host)")
                    }
                }
            }
        }

        // Scam wording
        val hits = CATEGORIES.filter { (_, words) -> words.any { it in text } }.map { it.first }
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

    private fun hostOf(url: String): String? {
        val noScheme = url.replace(Regex("^(?i)https?://"), "").removePrefix("www.")
        val host = noScheme.substringBefore('/').substringBefore('?').substringBefore('#')
            .substringAfter('@').trimEnd('.', ',', ')', ']')
        return host.takeIf { it.contains('.') }
    }
}
