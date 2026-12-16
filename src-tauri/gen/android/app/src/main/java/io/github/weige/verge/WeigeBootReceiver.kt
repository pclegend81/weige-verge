package io.github.weige.verge

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build

class WeigeBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != "android.intent.action.QUICKBOOT_POWERON" &&
            action != "com.htc.intent.action.QUICKBOOT_POWERON"
        ) {
            return
        }

        val prefs = context.getSharedPreferences(WeigeVpnService.PREFS_NAME, Context.MODE_PRIVATE)
        val autoLaunch = prefs.getBoolean(WeigeVpnService.KEY_AUTO_LAUNCH, false)
        if (!autoLaunch) return

        val configPath = prefs.getString(WeigeVpnService.KEY_CONFIG_PATH, "") ?: ""
        val homeDir = prefs.getString(WeigeVpnService.KEY_HOME_DIR, context.filesDir.absolutePath)
            ?: context.filesDir.absolutePath

        if (configPath.isBlank()) return

        // Only start automatically if VPN permission was already granted by user
        if (VpnService.prepare(context) == null) {
            val svcIntent = Intent(context, WeigeVpnService::class.java).apply {
                this.action = WeigeVpnService.ACTION_START
                putExtra(WeigeVpnService.EXTRA_HOME_DIR, homeDir)
                putExtra(WeigeVpnService.EXTRA_CONFIG_PATH, configPath)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svcIntent)
            } else {
                context.startService(svcIntent)
            }
        }
    }
}
