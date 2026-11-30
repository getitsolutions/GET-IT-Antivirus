package com.mobisafe.app.scanner

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile

/** Lists what is inside ZIP and RAR files without extracting them. */
object ArchiveInspector {
    data class Entry(val name: String, val encrypted: Boolean, val packed: Long, val size: Long)

    data class Report(
        val entryCount: Int = 0,
        val risky: List<String> = emptyList(),
        val nested: List<String> = emptyList(),
        val encrypted: Boolean = false,
        val isApk: Boolean = false,
        val hasMacro: Boolean = false,
        val bomb: Boolean = false,
        val error: String? = null
    )

    fun inspectZip(file: File): Report = try {
        build(readZipEntries(file))
    } catch (e: Exception) {
        Report(error = "damaged or unusual ZIP")
    }

    fun inspectRar(file: File): Report = try {
        com.github.junrar.Archive(file).use { a ->
            build(a.fileHeaders.map { h ->
                Entry(h.fileName ?: "", h.isEncrypted, h.fullPackSize, h.fullUnpackSize)
            })
        }
    } catch (t: Throwable) {
        val n = t.javaClass.simpleName
        Report(error = if (n.contains("V5", true)) "RAR5 format" else "password-locked or damaged RAR")
    }

    private fun build(entries: List<Entry>): Report {
        val names = entries.map { it.name }
        val isApk = names.contains("AndroidManifest.xml") && names.contains("classes.dex")
        val risky = if (isApk) emptyList() else
            entries.filter { NameRules.isRiskyEntry(it.name) }.map { it.name.substringAfterLast('/') }.take(5)
        val nested = names.filter { NameRules.ext(it) in NameRules.ARCHIVE_EXT }.map { it.substringAfterLast('/') }.take(5)
        val total = entries.sumOf { if (it.size > 0) it.size else 0L }
        val packed = entries.sumOf { if (it.packed > 0) it.packed else 0L }
        val bomb = total > 4L * 1024 * 1024 * 1024 ||
            (packed > 0 && total / packed > 200 && total > 500L * 1024 * 1024)
        return Report(
            entryCount = entries.size,
            risky = risky,
            nested = nested,
            encrypted = entries.any { it.encrypted },
            isApk = isApk,
            hasMacro = names.any { it.endsWith("vbaProject.bin", ignoreCase = true) },
            bomb = bomb
        )
    }

    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)
    private fun u32(b: ByteArray, o: Int): Long =
        (u16(b, o).toLong()) or (u16(b, o + 2).toLong() shl 16)

    /** Reads the ZIP central directory (names, sizes, encryption flag). */
    private fun readZipEntries(file: File, max: Int = 20000): List<Entry> {
        RandomAccessFile(file, "r").use { raf ->
            val len = raf.length()
            if (len < 22) throw IOException("too small")
            val tailLen = minOf(len, 65_557L).toInt()
            val tail = ByteArray(tailLen)
            raf.seek(len - tailLen)
            raf.readFully(tail)
            var eocd = -1
            for (i in tailLen - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4b.toByte() &&
                    tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                ) { eocd = i; break }
            }
            if (eocd < 0) throw IOException("no central directory")
            val cdSize = u32(tail, eocd + 12)
            val cdOffset = u32(tail, eocd + 16)
            if (cdOffset == 0xFFFFFFFFL || cdOffset + cdSize > len) throw IOException("zip64 or damaged")
            val cd = ByteArray(minOf(cdSize, 64L * 1024 * 1024).toInt())
            raf.seek(cdOffset)
            raf.readFully(cd)
            val out = ArrayList<Entry>()
            var p = 0
            while (p + 46 <= cd.size && out.size < max) {
                if (u32(cd, p) != 0x02014b50L) break
                val flags = u16(cd, p + 8)
                val packed = u32(cd, p + 20)
                val size = u32(cd, p + 24)
                val nl = u16(cd, p + 28)
                val xl = u16(cd, p + 30)
                val cl = u16(cd, p + 32)
                if (p + 46 + nl > cd.size) break
                val cs = if ((flags and 0x800) != 0) Charsets.UTF_8 else Charsets.ISO_8859_1
                out += Entry(String(cd, p + 46, nl, cs), (flags and 1) != 0, packed, size)
                p += 46 + nl + xl + cl
            }
            return out
        }
    }
}
