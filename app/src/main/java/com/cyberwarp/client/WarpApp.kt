package com.cyberwarp.client

import android.app.Application
import android.content.Context
import com.cyberwarp.client.data.SettingsRepository
import com.cyberwarp.client.data.WarpConfigManager

class WarpApp : Application() {
    val repository by lazy { SettingsRepository(this) }
    val warpConfigManager by lazy { WarpConfigManager(this) }
}

val Context.repo: SettingsRepository
    get() = (applicationContext as WarpApp).repository

val Context.warpConfig: WarpConfigManager
    get() = (applicationContext as WarpApp).warpConfigManager
