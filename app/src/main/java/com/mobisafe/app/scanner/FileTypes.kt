package com.mobisafe.app.scanner

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

object FileTypes {
    enum class Kind { ZIP, RAR, SEVEN_Z, GZIP, EXE, ELF, DEX, PDF, OLE, JPEG, PNG, GIF, WEBP, MP4, OGG, MP3, UNKNOWN }

    fun readHead(file: File, n: Int): ByteArray = FileInputStream(file).use { input ->
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(b, off, n - off)
            if (r < 0) break
            off += r
        }
        b.copyOf(off)
    }

    fun detect(h: ByteArray): Kind {
        fun at(off: Int, vararg v: Int): Boolean =
            h.size >= off + v.size && v.indices.all { h[off + it] == v[it].toByte() }
        return when {
            at(0, 0x50, 0x4B, 0x03, 0x04) || at(0, 0x50, 0x4B, 0x05, 0x06) -> Kind.ZIP
            at(0, 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07) -> Kind.RAR
            at(0, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C) -> Kind.SEVEN_Z
            at(0, 0x1F, 0x8B) -> Kind.GZIP
            at(0, 0x4D, 0x5A) -> Kind.EXE
            at(0, 0x7F, 0x45, 0x4C, 0x46) -> Kind.ELF
            at(0, 0x64, 0x65, 0x78, 0x0A) -> Kind.DEX
            at(0, 0x25, 0x50, 0x44, 0x46) -> Kind.PDF
            at(0, 0xD0, 0xCF, 0x11, 0xE0) -> Kind.OLE
            at(0, 0xFF, 0xD8, 0xFF) -> Kind.JPEG
            at(0, 0x89, 0x50, 0x4E, 0x47) -> Kind.PNG
            at(0, 0x47, 0x49, 0x46, 0x38) -> Kind.GIF
            at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50) -> Kind.WEBP
            at(4, 0x66, 0x74, 0x79, 0x70) -> Kind.MP4
            at(0, 0x4F, 0x67, 0x67, 0x53) -> Kind.OGG
            at(0, 0x49, 0x44, 0x33) || at(0, 0xFF, 0xFB) -> Kind.MP3
            else -> Kind.UNKNOWN
        }
    }

    fun isMedia(k: Kind) = k in setOf(Kind.JPEG, Kind.PNG, Kind.GIF, Kind.WEBP, Kind.MP4, Kind.OGG, Kind.MP3)

    /** Reads up to [maxBytes] as Latin-1 text (byte-safe) for pattern checks. */
    fun readText(file: File, maxBytes: Int): String = FileInputStream(file).use { input ->
        val buf = ByteArray(minOf(maxBytes.toLong(), file.length()).toInt())
        var off = 0
        while (off < buf.size) {
            val r = input.read(buf, off, buf.size - off)
            if (r < 0) break
            off += r
        }
        String(buf, 0, off, Charsets.ISO_8859_1)
    }

    fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val r = input.read(buf)
                if (r < 0) break
                md.update(buf, 0, r)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }
}
