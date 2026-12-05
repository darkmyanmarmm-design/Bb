package com.cyberwarp.client

import android.app.Application
import android.content.Context
import com.cyberwarp.client.data.AppRulesRepository
import com.cyberwarp.client.data.SettingsRepository
import com.cyberwarp.client.data.WarpRegistrationManager

class WarpApp : Application() {
    val repository by lazy { SettingsRepository(this) }
    val warpAccounts by lazy { WarpRegistrationManager(this) }
    val appRules by lazy { AppRulesRepository(this) }
}

val Context.repo: SettingsRepository
    get() = (applicationContext as WarpApp).repository

val Context.warpAccounts: WarpRegistrationManager
    get() = (applicationContext as WarpApp).warpAccounts

val Context.appRules: AppRulesRepository
    get() = (applicationContext as WarpApp).appRules
