package com.mobisafe.app.cloud

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.util.Locale

/**
 * Every detection list the app uses, in one place: the built-in lists below, plus rules
 * downloaded from Mobisafe Cloud, minus rules the cloud admin switched off.
 * Updating the cloud changes detection on every phone without a new APK.
 */
object RuleBook {

    data class Snapshot(
        val phrases: List<Pair<String, List<String>>>,
        val brands: List<String>,
        val official: List<String>,
        val shorteners: Set<String>,
        val riskyTlds: Set<String>,
        val remoteApps: Map<String, String>,
        val mirrorApps: Map<String, String>,
        val moddedWhatsApp: Set<String>,
        val scamWords: List<String>,
        val trustedStores: Set<String>,
        val version: Long
    )

    private const val FILE = "cloud_rules.json"
    @Volatile private var snap: Snapshot? = null
    @Volatile private var appContext: Context? = null

    fun init(c: Context) {
        appContext = c.applicationContext
    }

    fun get(): Snapshot {
        snap?.let { return it }
        synchronized(this) {
            snap?.let { return it }
            val built = build(loadCloud())
            snap = built
            return built
        }
    }

    /** Saves rules downloaded from the cloud and switches to them immediately. */
    fun applyCloud(c: Context, json: JSONObject) {
        File(c.filesDir, FILE).writeText(json.toString())
        synchronized(this) { snap = build(json) }
    }

    private fun loadCloud(): JSONObject? {
        val c = appContext ?: return null
        val f = File(c.filesDir, FILE)
        if (!f.exists()) return null
        return try { JSONObject(f.readText()) } catch (e: Exception) { null }
    }

    private fun build(cloud: JSONObject?): Snapshot {
        val rules = cloud?.optJSONObject("rules")
        val disabled = cloud?.optJSONObject("disabled")

        fun cloudItems(kind: String): List<Pair<String, String?>> {
            val arr = rules?.optJSONArray(kind) ?: return emptyList()
            return (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                val v = o.optString("v").trim().lowercase(Locale.ROOT)
                if (v.isEmpty()) null else v to (if (o.has("x")) o.optString("x") else null)
            }
        }
        fun off(kind: String): Set<String> {
            val arr = disabled?.optJSONArray(kind) ?: return emptySet()
            return (0 until arr.length()).map { arr.optString(it).lowercase(Locale.ROOT) }.toSet()
        }
        fun strings(kind: String, builtin: Collection<String>): List<String> =
            (builtin.map { it.lowercase(Locale.ROOT) } + cloudItems(kind).map { it.first }).distinct() - off(kind)
        fun apps(kind: String, builtin: Map<String, String>): Map<String, String> {
            val m = LinkedHashMap(builtin)
            cloudItems(kind).forEach { (pkg, label) -> m[pkg] = label ?: pkg }
            off(kind).forEach { m.remove(it) }
            return m
        }

        val phraseMap = LinkedHashMap<String, MutableList<String>>()
        BUILTIN_PHRASES.forEach { (cat, words) -> phraseMap[cat] = words.toMutableList() }
        cloudItems("phrase").forEach { (p, cat) ->
            val key = cat ?: "scam"
            val list = phraseMap.getOrPut(key) { mutableListOf() }
            if (p !in list) list.add(p)
        }
        val offPhrases = off("phrase")
        val phrases = phraseMap.map { (k, v) -> k to v.filter { it !in offPhrases } }.filter { it.second.isNotEmpty() }

        return Snapshot(
            phrases = phrases,
            brands = strings("brand", BUILTIN_BRANDS),
            official = strings("official", BUILTIN_OFFICIAL),
            shorteners = strings("shortener", BUILTIN_SHORTENERS).toSet(),
            riskyTlds = strings("risky_tld", BUILTIN_RISKY_TLDS).toSet(),
            remoteApps = apps("remote_app", BUILTIN_REMOTE_APPS),
            mirrorApps = apps("mirror_app", BUILTIN_MIRROR_APPS),
            moddedWhatsApp = strings("modded_whatsapp", BUILTIN_MODDED_WHATSAPP).toSet(),
            scamWords = strings("scam_word", BUILTIN_SCAM_WORDS),
            trustedStores = strings("trusted_store", BUILTIN_TRUSTED_STORES).toSet(),
            version = cloud?.optLong("version") ?: 0L
        )
    }

    // ---------------- built-in rules (work offline, before the first cloud sync) ----------------

    val BUILTIN_PHRASES: List<Pair<String, List<String>>> = listOf(
        "bank / KYC threat" to listOf(
            "kyc", "account will be blocked", "account blocked", "account suspended", "account band", "khata band",
            "pan card update", "pan update", "aadhaar link", "aadhar link", "card blocked", "net banking blocked",
            "reward points", "redeem points", "credit card limit", "केवाईसी", "खाता बंद", "पैन कार्ड"
        ),
        "OTP / PIN request" to listOf(
            "share otp", "send otp", "tell otp", "otp bata", "otp bhej", "6 digit code", "6-digit code", "verification code",
            "upi pin", "enter pin to receive", "mpin", "cvv", "ओटीपी"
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

    val BUILTIN_BRANDS = listOf(
        "sbi", "yono", "hdfc", "icici", "axis", "kotak", "pnb", "bankofbaroda", "canara", "paytm", "phonepe",
        "gpay", "googlepay", "bhim", "npci", "kyc", "uidai", "aadhaar", "aadhar", "incometax", "parivahan",
        "echallan", "epfo", "uppcl", "bescom", "indiapost", "lic", "whatsapp", "amazon", "flipkart"
    )

    val BUILTIN_OFFICIAL = listOf(
        "sbi.co.in", "onlinesbi.sbi", "sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
        "pnbindia.in", "bankofbaroda.in", "canarabank.com", "paytm.com", "phonepe.com", "npci.org.in",
        "bhimupi.org.in", "gov.in", "nic.in", "uidai.gov.in", "epfindia.gov.in", "licindia.in", "indiapost.gov.in",
        "whatsapp.com", "whatsapp.net", "wa.me", "amazon.in", "amazon.com", "flipkart.com", "google.com",
        "youtube.com", "youtu.be", "instagram.com", "facebook.com"
    )

    val BUILTIN_SHORTENERS = listOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "tiny.cc",
        "s.id", "goo.su", "ow.ly", "rebrand.ly", "bitly.ws", "v.gd", "shorturl.gg", "t.co", "lnkd.in", "surl.li", "tinu.be"
    )

    val BUILTIN_RISKY_TLDS = listOf(
        "xyz", "top", "click", "icu", "buzz", "rest", "cyou", "shop", "live", "club", "vip", "work", "tk", "ml", "ga", "cf", "gq", "link"
    )

    val BUILTIN_REMOTE_APPS = mapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.host.market" to "TeamViewer Host",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.carriez.flutter_hbb" to "RustDesk",
        "com.sand.airdroid" to "AirDroid",
        "com.sand.airmirror" to "AirMirror",
        "com.sand.airdroidbiz" to "AirDroid Business",
        "com.koushikdutta.vysor" to "Vysor",
        "com.apowersoft.mirror" to "ApowerMirror",
        "com.splashtop.remote.pad.v2" to "Splashtop",
        "com.zoho.assist.agent" to "Zoho Assist"
    )

    val BUILTIN_MIRROR_APPS = mapOf("com.microsoft.appmanager" to "Link to Windows (Phone Link)")

    val BUILTIN_MODDED_WHATSAPP = listOf("com.aero", "io.fouad.whatsapp")

    val BUILTIN_SCAM_WORDS = listOf(
        "sbi", "yono", "hdfc", "icici", "axis", "kotak", "pnb", "bank", "kyc", "rto", "challan",
        "parivahan", "pm kisan", "pmkisan", "kisan", "aadhaar", "aadhar", "pan card", "electricity",
        "bijli", "invitation", "invite", "wedding", "shaadi", "marriage", "reward", "refund",
        "income tax", "customer care", "customer support", "courier", "delivery", "whatsapp",
        "update", "gift", "loan", "credit card", "bonus", "lottery", "upi", "paytm", "phonepe",
        "gpay", "google pay", "bescom", "uppcl", "gas", "lpg", "traffic"
    )

    val BUILTIN_TRUSTED_STORES = listOf(
        "com.android.vending", "com.google.android.feedback",
        "com.sec.android.app.samsungapps", "com.huawei.appmarket",
        "com.xiaomi.market", "com.xiaomi.mipicks", "com.oppo.market", "com.heytap.market",
        "com.vivo.appstore", "com.bbk.appstore", "com.amazon.venezia"
    )
}
