package com.mobisafe.app.alert

import android.content.Context
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import com.mobisafe.app.util.Prefs

/** Loud siren + vibration. Uses the ALARM sound stream so it is heard even when the ringer is on silent. */
object Alarm {
    private var player: MediaPlayer? = null
    private val handler = Handler(Looper.getMainLooper())
    private const val DURATION_MS = 10_000L

    fun start(c: Context) {
        handler.post {
            stopNow()
            val app = c.applicationContext
            vibrate(app)
            if (!Prefs.alarmSound(app)) return@post
            val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                ?: return@post
            try {
                player = MediaPlayer().apply {
                    setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_ALARM)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build()
                    )
                    setDataSource(app, uri)
                    isLooping = true
                    prepare()
                    start()
                }
            } catch (e: Exception) {
                stopNow()
            }
            handler.postDelayed({ stopNow() }, DURATION_MS)
        }
    }

    fun stop() {
        handler.post { stopNow() }
    }

    private fun stopNow() {
        handler.removeCallbacksAndMessages(null)
        player?.let {
            try { it.stop() } catch (e: Exception) { }
            it.release()
        }
        player = null
    }

    @Suppress("DEPRECATION")
    private fun vibrate(c: Context) {
        try {
            val v: Vibrator? = if (Build.VERSION.SDK_INT >= 31)
                c.getSystemService(VibratorManager::class.java)?.defaultVibrator
            else c.getSystemService(Vibrator::class.java)
            v?.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 700, 300, 700, 300, 700, 300, 1200), -1))
        } catch (e: Exception) { }
    }
}
