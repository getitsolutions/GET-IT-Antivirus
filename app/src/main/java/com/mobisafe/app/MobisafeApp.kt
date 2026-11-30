package com.mobisafe.app

import android.app.Application
import com.mobisafe.app.service.Notifications

class MobisafeApp : Application() {
    override fun onCreate() {
        super.onCreate()
        com.mobisafe.app.util.CrashReporter.install(this)
        Notifications.createChannels(this)
        com.mobisafe.app.cloud.RuleBook.init(this)
        com.mobisafe.app.cloud.BadHosts.init(this)
    }
}
