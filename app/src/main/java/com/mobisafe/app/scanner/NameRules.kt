package com.mobisafe.app.scanner

import java.util.Locale

object NameRules {
    val APK_EXT = setOf("apk", "apks", "xapk", "apkm")
    val WIN_EXEC = setOf(
        "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh",
        "hta", "ps1", "msi", "lnk", "jar", "cpl", "reg", "dll"
    )
    val MACRO_EXT = setOf("docm", "xlsm", "pptm", "dotm", "xltm", "xlam")
    val ARCHIVE_EXT = setOf("zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso")
    val DECOY_EXT = setOf(
        "jpg", "jpeg", "png", "gif", "webp", "heic", "pdf", "doc", "docx", "xls", "xlsx",
        "ppt", "pptx", "txt", "csv", "mp4", "mp3", "3gp", "opus", "m4a", "avi", "mkv", "vcf"
    )
    val MEDIA_EXT = setOf(
        "jpg", "jpeg", "png", "gif", "webp", "heic", "mp4", "3gp", "mp3", "opus", "m4a",
        "ogg", "aac", "mkv", "avi", "wav", "amr"
    )
    /** File types that are legitimately ZIP inside. */
    val ZIP_BASED_OK = setOf(
        "zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "apks", "xapk", "apkm",
        "epub", "aab", "kmz", "cbz", "ipa", "obb", "wastickers", "xps", "oxps", "3mf"
    )
    /** Names used by fake bank / govt / invite APKs sent on WhatsApp in India. */
    private val SCAM_WORDS = listOf(
        "sbi", "yono", "hdfc", "icici", "axis", "kotak", "pnb", "bank", "kyc", "rto", "challan",
        "parivahan", "pm kisan", "pmkisan", "kisan", "aadhaar", "aadhar", "pan card", "electricity",
        "bijli", "invitation", "invite", "wedding", "shaadi", "marriage", "reward", "refund",
        "income tax", "customer care", "customer support", "courier", "delivery", "whatsapp",
        "update", "gift", "loan", "credit card", "bonus", "lottery", "upi", "paytm", "phonepe",
        "gpay", "google pay", "bescom", "uppcl", "gas", "lpg", "traffic"
    )

    fun ext(name: String): String = name.substringAfterLast('.', "").trim().lowercase(Locale.ROOT)

    fun doubleExtension(lower: String): String? {
        val parts = lower.split('.')
        if (parts.size < 3) return null
        val last = parts.last().trim()
        val prev = parts[parts.size - 2].trim()
        return if ((last in APK_EXT || last in WIN_EXEC) && prev in DECOY_EXT)
            "Double extension: looks like a .$prev file but is really a .$last program"
        else null
    }

    fun isRiskyEntry(entryName: String): Boolean {
        val e = ext(entryName.substringAfterLast('/'))
        return e in APK_EXT || e in WIN_EXEC || e == "dex"
    }

    fun scamWordIn(lower: String): String? = SCAM_WORDS.firstOrNull { lower.contains(it) }
}
