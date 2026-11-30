package com.mobisafe.app.scanner

import android.content.Context
import com.mobisafe.app.model.Severity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID

/**
 * Moves dangerous files into Mobisafe's private storage, scrambled so they can't be
 * opened or installed by accident. They can be restored or deleted later.
 */
object Quarantine {
    data class Item(
        val id: String, val name: String, val originalPath: String,
        val reason: String, val severity: String, val time: Long, val size: Long
    )

    private fun dir(c: Context) = File(c.filesDir, "quarantine").apply { mkdirs() }
    private fun index(c: Context) = File(dir(c), "index.json")

    @Synchronized
    fun list(c: Context): List<Item> {
        val f = index(c)
        if (!f.exists()) return emptyList()
        return try {
            val arr = JSONArray(f.readText())
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                Item(
                    o.getString("id"), o.getString("name"), o.getString("path"),
                    o.optString("reason"), o.optString("severity", "HIGH"),
                    o.optLong("time"), o.optLong("size")
                )
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun count(c: Context) = list(c).size

    private fun save(c: Context, items: List<Item>) {
        val arr = JSONArray()
        items.forEach {
            arr.put(
                JSONObject().put("id", it.id).put("name", it.name).put("path", it.originalPath)
                    .put("reason", it.reason).put("severity", it.severity)
                    .put("time", it.time).put("size", it.size)
            )
        }
        index(c).writeText(arr.toString())
    }

    private fun xorCopy(input: InputStream, output: OutputStream) {
        val buf = ByteArray(64 * 1024)
        while (true) {
            val r = input.read(buf)
            if (r < 0) break
            for (k in 0 until r) buf[k] = (buf[k].toInt() xor 0x5A).toByte()
            output.write(buf, 0, r)
        }
    }

    @Synchronized
    fun add(c: Context, file: File, reason: String, severity: Severity): Boolean {
        if (!file.isFile) return false
        val id = UUID.randomUUID().toString()
        val dest = File(dir(c), "$id.bin")
        val size = file.length()
        try {
            file.inputStream().use { i -> dest.outputStream().use { o -> xorCopy(i, o) } }
        } catch (e: IOException) {
            dest.delete()
            return false
        }
        if (dest.length() != size || !file.delete()) {
            dest.delete()
            return false
        }
        save(c, list(c) + Item(id, file.name, file.absolutePath, reason, severity.name, System.currentTimeMillis(), size))
        return true
    }

    @Synchronized
    fun restore(c: Context, id: String): Boolean {
        val items = list(c)
        val item = items.firstOrNull { it.id == id } ?: return false
        val src = File(dir(c), "$id.bin")
        var target = File(item.originalPath)
        if (target.exists()) target = File(target.parentFile, "restored_" + target.name)
        return try {
            target.parentFile?.mkdirs()
            src.inputStream().use { i -> target.outputStream().use { o -> xorCopy(i, o) } }
            src.delete()
            save(c, items.filter { it.id != id })
            true
        } catch (e: IOException) {
            false
        }
    }

    @Synchronized
    fun delete(c: Context, id: String): Boolean {
        File(dir(c), "$id.bin").delete()
        save(c, list(c).filter { it.id != id })
        return true
    }
}
