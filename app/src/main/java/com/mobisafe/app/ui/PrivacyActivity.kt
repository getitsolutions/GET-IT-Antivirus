package com.mobisafe.app.ui

import android.Manifest
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.mobisafe.app.databinding.ActivityListBinding
import com.mobisafe.app.model.Action
import com.mobisafe.app.model.Finding
import com.mobisafe.app.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Privacy check: which of your apps can use the camera, microphone, location, contacts, SMS and calls. */
class PrivacyActivity : AppCompatActivity() {

    private lateinit var b: ActivityListBinding
    private lateinit var adapter: FindingAdapter

    private val groups = linkedMapOf(
        "SMS / OTPs" to listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS),
        "camera" to listOf(Manifest.permission.CAMERA),
        "microphone" to listOf(Manifest.permission.RECORD_AUDIO),
        "exact location" to listOf(Manifest.permission.ACCESS_FINE_LOCATION),
        "contacts" to listOf(Manifest.permission.READ_CONTACTS),
        "call history" to listOf(Manifest.permission.READ_CALL_LOG),
        "phone calls" to listOf(Manifest.permission.CALL_PHONE, Manifest.permission.READ_PHONE_STATE),
        "body sensors" to listOf(Manifest.permission.BODY_SENSORS)
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityListBinding.inflate(layoutInflater)
        setContentView(b.root)
        title = "Privacy check"
        adapter = FindingAdapter { f, a -> ActionHandler.handle(this, f, a) { } }
        b.recycler.layoutManager = LinearLayoutManager(this)
        b.recycler.adapter = adapter
    }

    override fun onResume() {
        super.onResume()
        load()
    }

    private fun load() {
        b.progress.isVisible = true
        b.txtHeader.text = "Checking what your apps can access…"
        lifecycleScope.launch {
            val list = withContext(Dispatchers.IO) { scan() }
            b.progress.isVisible = false
            adapter.submit(list)
            val risky = list.count { it.severity.rank >= Severity.MEDIUM.rank }
            b.txtHeader.text = "${list.size} apps can use private data. " +
                (if (risky > 0) "$risky can read SMS/OTPs or use several sensitive permissions — check those first. " else "") +
                "Tap Permissions to switch off anything an app doesn't need."
        }
    }

    @Suppress("DEPRECATION")
    private fun scan(): List<Finding> {
        val pm = packageManager
        val pkgs: List<PackageInfo> = try {
            if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            else pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        } catch (e: Exception) { emptyList() }
        val out = mutableListOf<Finding>()
        for (pi in pkgs) {
            val ai = pi.applicationInfo ?: continue
            if ((ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) continue
            if (pi.packageName == packageName) continue
            val req = pi.requestedPermissions ?: continue
            val flags = pi.requestedPermissionsFlags ?: continue
            val granted = req.filterIndexed { i, _ -> i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 }.toSet()
            val uses = groups.filter { (_, perms) -> perms.any { it in granted } }.keys.toList()
            if (uses.isEmpty()) continue
            val sev = when {
                "SMS / OTPs" in uses -> Severity.MEDIUM
                uses.size >= 5 -> Severity.MEDIUM
                uses.size >= 3 -> Severity.LOW
                else -> Severity.INFO
            }
            val label = try { pm.getApplicationLabel(ai).toString() } catch (e: Exception) { pi.packageName }
            out.add(
                Finding(
                    id = "perm:${pi.packageName}", title = label,
                    detail = "Can use: ${uses.joinToString()}" +
                        (if ("SMS / OTPs" in uses) "\n• Reading SMS means it can see bank OTPs. Keep this only for your SMS app or a bank app you trust." else ""),
                    severity = sev, packageName = pi.packageName,
                    actions = listOf(
                        Action(Action.Type.APP_INFO, "Permissions", pi.packageName),
                        Action(Action.Type.UNINSTALL_APP, "Uninstall", pi.packageName)
                    )
                )
            )
        }
        return out.sortedWith(compareByDescending<Finding> { it.severity.rank }.thenByDescending { it.detail.length })
    }
}
