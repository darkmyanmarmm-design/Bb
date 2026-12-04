package com.cyberwarp.client

import android.app.Application
import android.content.Context
import com.cyberwarp.client.data.SettingsRepository

class WarpApp : Application() {
    val repository by lazy { SettingsRepository(this) }
}

val Context.repo: SettingsRepository
    get() = (applicationContext as WarpApp).repository
