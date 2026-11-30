package com.mobisafe.app.util

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.Build

/**
 * Wi-Fi safety: warns when the phone is on an open Wi-Fi (no password), where others on the
 * same network can watch traffic — risky for banking and UPI. Needs Android 12 or newer.
 */
object WifiGuard {

    /** True = open Wi-Fi, false = protected, null = not on Wi-Fi or can't tell on this Android version. */
    fun isOpen(caps: NetworkCapabilities?): Boolean? {
        if (Build.VERSION.SDK_INT < 31 || caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return null
        val info = caps.transportInfo as? WifiInfo ?: return null
        val t = info.currentSecurityType
        if (t == WifiInfo.SECURITY_TYPE_UNKNOWN) return null
        return t == WifiInfo.SECURITY_TYPE_OPEN
    }

    fun currentIsOpen(c: Context): Boolean? {
        val cm = c.getSystemService(ConnectivityManager::class.java) ?: return null
        return isOpen(cm.getNetworkCapabilities(cm.activeNetwork))
    }

    /** Calls [onOpenWifi] each time the phone joins an open Wi-Fi. Returns the callback so it can be unregistered. */
    fun watch(c: Context, onOpenWifi: () -> Unit): ConnectivityManager.NetworkCallback? {
        if (Build.VERSION.SDK_INT < 31) return null
        val cm = c.getSystemService(ConnectivityManager::class.java) ?: return null
        var warnedFor: Network? = null
        val cb = object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (isOpen(caps) == true && warnedFor != network) {
                    warnedFor = network
                    onOpenWifi()
                }
            }
        }
        return try {
            cm.registerDefaultNetworkCallback(cb)
            cb
        } catch (e: Exception) {
            null
        }
    }

    fun stop(c: Context, cb: ConnectivityManager.NetworkCallback?) {
        if (cb == null) return
        try { c.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) } catch (e: Exception) { }
    }
}
