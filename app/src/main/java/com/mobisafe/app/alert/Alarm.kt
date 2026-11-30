package com.mobisafe.app.alert

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import com.mobisafe.app.util.Prefs
import java.util.Locale

/**
 * Danger alarm, in three parts (all on the ALARM sound channel, so it is heard even on silent):
 *   1. a loud buzzer + vibration,
 *   2. a spoken warning — "Warning! Your mobile is not safe. Kindly delete the file." (English or Hindi),
 *   3. the siren, until the user taps Stop (or 12 seconds).
 */
object Alarm {
    private val handler = Handler(Looper.getMainLooper())
    private var player: MediaPlayer? = null
    private var tone: ToneGenerator? = null
    private var tts: TextToSpeech? = null
    private var savedVolume = -1
    private var running = false

    private const val BUZZ_MS = 2_400L
    private const val SIREN_MS = 12_000L

    fun start(c: Context, speech: Speech = Speech.FILE) {
        val app = c.applicationContext
        handler.post {
            stopNow(app)
            running = true
            raiseVolume(app)
            vibrate(app)
            if (!Prefs.alarmSound(app)) return@post
            buzz()
            handler.postDelayed({
                if (!running) return@postDelayed
                if (Prefs.voiceWarning(app)) speak(app, speech) { siren(app) } else siren(app)
            }, BUZZ_MS)
        }
    }

    fun stop(c: Context? = null) {
        handler.post { stopNow(c?.applicationContext) }
    }

    // ---- 1. buzzer ----
    private fun buzz() {
        try {
            tone = ToneGenerator(AudioManager.STREAM_ALARM, ToneGenerator.MAX_VOLUME)
            var n = 0
            val beep = object : Runnable {
                override fun run() {
                    if (!running || n >= 4) return
                    tone?.startTone(ToneGenerator.TONE_SUP_ERROR, 450)
                    n++
                    handler.postDelayed(this, 600)
                }
            }
            handler.post(beep)
        } catch (e: Exception) { }
    }

    // ---- 2. spoken warning ----
    enum class Speech { FILE, FILE_REMOVED, MESSAGE, APP }

    private fun words(s: Speech, hindi: Boolean): String = if (hindi) when (s) {
        Speech.FILE -> "चेतावनी! आपका मोबाइल सुरक्षित नहीं है। कृपया यह फ़ाइल तुरंत डिलीट करें।"
        Speech.FILE_REMOVED -> "चेतावनी! आपका मोबाइल सुरक्षित नहीं था। खतरनाक फ़ाइल हटा दी गई है। कृपया वह मैसेज भी डिलीट करें।"
        Speech.MESSAGE -> "चेतावनी! आपका मोबाइल सुरक्षित नहीं है। इस मैसेज का लिंक मत खोलिए। कृपया इसे डिलीट करें।"
        Speech.APP -> "चेतावनी! आपका मोबाइल सुरक्षित नहीं है। कृपया खतरनाक ऐप को तुरंत अनइंस्टॉल करें।"
    } else when (s) {
        Speech.FILE -> "Warning! Your mobile is not safe. Kindly delete the file."
        Speech.FILE_REMOVED -> "Warning! Your mobile was not safe. Mobisafe has removed the dangerous file. Kindly delete the message too."
        Speech.MESSAGE -> "Warning! Your mobile is not safe. Do not open this message. Kindly delete it."
        Speech.APP -> "Warning! Your mobile is not safe. Kindly uninstall the dangerous app."
    }

    private fun speak(app: Context, s: Speech, then: () -> Unit) {
        var started = false
        val fallback = Runnable { if (running && !started) then() } // TTS missing or slow: go straight to the siren
        handler.postDelayed(fallback, 4_000)
        tts = TextToSpeech(app) { status ->
            handler.post {
                val t = tts
                if (!running || t == null || status != TextToSpeech.SUCCESS) return@post
                val wantHindi = Prefs.voiceHindi(app)
                val hindiOk = wantHindi && t.setLanguage(Locale("hi", "IN")) >= TextToSpeech.LANG_AVAILABLE
                if (!hindiOk) t.setLanguage(Locale("en", "IN"))
                t.setAudioAttributes(
                    AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build()
                )
                t.setSpeechRate(0.9f)
                t.setOnUtteranceProgressListener(object : UtteranceProgressListener() {
                    override fun onStart(id: String?) { started = true }
                    override fun onDone(id: String?) { if (id == "warn2") handler.post { if (running) then() } }
                    @Deprecated("Deprecated in Java")
                    override fun onError(id: String?) { handler.post { if (running) then() } }
                })
                val text = words(s, hindiOk)
                val params = Bundle().apply { putInt(TextToSpeech.Engine.KEY_PARAM_STREAM, AudioManager.STREAM_ALARM) }
                t.speak(text, TextToSpeech.QUEUE_FLUSH, params, "warn1")
                t.speak(text, TextToSpeech.QUEUE_ADD, params, "warn2") // said twice
            }
        }
    }

    // ---- 3. siren ----
    private fun siren(app: Context) {
        if (!running) return
        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
            ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
            ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            ?: return
        try {
            player = MediaPlayer().apply {
                setAudioAttributes(
                    AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build()
                )
                setDataSource(app, uri)
                isLooping = true
                prepare()
                start()
            }
        } catch (e: Exception) {
            player?.release()
            player = null
        }
        handler.postDelayed({ stopNow(app) }, SIREN_MS)
    }

    /** Alarm volume to maximum while the alarm plays; restored afterwards. */
    private fun raiseVolume(c: Context) {
        try {
            val am = c.getSystemService(AudioManager::class.java) ?: return
            savedVolume = am.getStreamVolume(AudioManager.STREAM_ALARM)
            am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
        } catch (e: Exception) {
            savedVolume = -1
        }
    }

    private fun stopNow(c: Context?) {
        running = false
        handler.removeCallbacksAndMessages(null)
        try { tone?.stopTone(); tone?.release() } catch (e: Exception) { }
        tone = null
        try { tts?.stop(); tts?.shutdown() } catch (e: Exception) { }
        tts = null
        player?.let {
            try { it.stop() } catch (e: Exception) { }
            it.release()
        }
        player = null
        if (savedVolume >= 0 && c != null) {
            try { c.getSystemService(AudioManager::class.java)?.setStreamVolume(AudioManager.STREAM_ALARM, savedVolume, 0) } catch (e: Exception) { }
            savedVolume = -1
        }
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
