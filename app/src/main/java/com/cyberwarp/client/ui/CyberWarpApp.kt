package com.cyberwarp.client.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.cyberwarp.client.ui.screens.AppRulesScreen
import com.cyberwarp.client.ui.screens.HomeScreen
import com.cyberwarp.client.ui.screens.ProfileEditorScreen
import com.cyberwarp.client.ui.screens.ProfilesScreen
import com.cyberwarp.client.ui.screens.ProxyScreen
import com.cyberwarp.client.ui.screens.SettingsScreen

private enum class Tab(val route: String, val label: String, val icon: ImageVector) {
    Home("home", "Home", Icons.Rounded.Home),
    Profiles("profiles", "Profiles", Icons.Rounded.Person),
    Proxy("proxy", "Proxy", Icons.Rounded.SettingsEthernet),
    Settings("settings", "Settings", Icons.Rounded.Settings)
}

private const val EDITOR_ROUTE = "profile/{id}"
private const val APPS_ROUTE = "apps"

@Composable
fun CyberWarpApp() {
    val nav = rememberNavController()
    val current = nav.currentBackStackEntryAsState().value?.destination?.route

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    // Full-screen pages (editor, per-app list) hide the bottom bar.
    val showBottomBar = current != EDITOR_ROUTE && current != APPS_ROUTE

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            if (showBottomBar) {
                NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                    Tab.entries.forEach { t ->
                        NavigationBarItem(
                            selected = current == t.route,
                            onClick = {
                                nav.navigate(t.route) {
                                    popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            icon = { Icon(t.icon, t.label) },
                            label = { Text(t.label) }
                        )
                    }
                }
            }
        }
    ) { pad ->
        NavHost(nav, startDestination = Tab.Home.route, modifier = Modifier.padding(pad)) {
            composable(Tab.Home.route) { HomeScreen() }

            composable(Tab.Profiles.route) {
                ProfilesScreen(onEdit = { id -> nav.navigate("profile/$id") })
            }

            composable(
                EDITOR_ROUTE,
                arguments = listOf(navArgument("id") { type = NavType.StringType })
            ) {
                ProfileEditorScreen(onBack = { nav.popBackStack() })
            }

            composable(Tab.Proxy.route) { ProxyScreen() }

            composable(Tab.Settings.route) {
                SettingsScreen(onOpenApps = { nav.navigate(APPS_ROUTE) })
            }

            composable(APPS_ROUTE) {
                AppRulesScreen(onBack = { nav.popBackStack() })
            }
        }
    }
}
