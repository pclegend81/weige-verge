package io.github.weige.verge

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class WeigeVpnService : VpnService() {
    companion object {
        const val ACTION_START = "io.github.weige.verge.VPN_START"
        const val ACTION_STOP = "io.github.weige.verge.VPN_STOP"
        const val EXTRA_HOME_DIR = "homeDir"
        const val EXTRA_CONFIG_PATH = "configPath"
        const val EXTRA_SECRET = "secret"
        const val EXTRA_REQ_SEQ = "reqSeq"
        const val PREFS_NAME = "weige_vpn_prefs"
        const val KEY_HOME_DIR = "last_home_dir"
        const val KEY_CONFIG_PATH = "last_config_path"
        const val KEY_SHOULD_RUN = "should_keep_running"
        const val KEY_AUTO_LAUNCH = "auto_launch"

        private const val CHANNEL_ID = "weige_vpn_channel"
        private const val NOTIFICATION_ID = 10086

        val requestSeq = AtomicLong(0)
        val completedSeq = AtomicLong(0)
        private val seqWaitLock = Object()

        fun awaitSeqCompleted(targetSeq: Long, timeoutMs: Long): Boolean {
            val deadline = System.currentTimeMillis() + timeoutMs
            synchronized(seqWaitLock) {
                while (completedSeq.get() < targetSeq) {
                    val remaining = deadline - System.currentTimeMillis()
                    if (remaining <= 0L) return false
                    try {
                        seqWaitLock.wait(remaining)
                    } catch (_: InterruptedException) {
                        return false
                    }
                }
                return true
            }
        }

        @Volatile
        var vpnActive: Boolean = false
            private set

        @Volatile
        var lastServiceError: String? = null
            private set

        fun detectPrivateDns(context: Context): Pair<Boolean, String?> {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
                return Pair(false, null)
            }
            return try {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    ?: return Pair(false, null)
                val activeNet = cm.activeNetwork ?: return Pair(false, null)
                val lp = cm.getLinkProperties(activeNet) ?: return Pair(false, null)
                Pair(lp.isPrivateDnsActive, lp.privateDnsServerName)
            } catch (_: Throwable) {
                Pair(false, null)
            }
        }
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private val workerExecutor = Executors.newSingleThreadExecutor()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        when (intent?.action) {
            ACTION_STOP -> {
                prefs.edit().putBoolean(KEY_SHOULD_RUN, false).apply()
                workerExecutor.execute { stopVpnInternal() }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val homeDir = intent.getStringExtra(EXTRA_HOME_DIR) ?: filesDir.absolutePath
                val configPath = intent.getStringExtra(EXTRA_CONFIG_PATH) ?: ""
                val secret = intent.getStringExtra(EXTRA_SECRET) ?: ""
                val seq = intent.getLongExtra(EXTRA_REQ_SEQ, 0L)
                prefs.edit()
                    .putString(KEY_HOME_DIR, homeDir)
                    .putString(KEY_CONFIG_PATH, configPath)
                    .putBoolean(KEY_SHOULD_RUN, true)
                    .apply()
                startForegroundNotification()
                acquireWakeLock()
                workerExecutor.execute { startVpnInternal(homeDir, configPath, secret, seq) }
            }
            null -> {
                // System restarted service after process kill (START_STICKY)
                val shouldRun = prefs.getBoolean(KEY_SHOULD_RUN, false)
                val homeDir = prefs.getString(KEY_HOME_DIR, filesDir.absolutePath) ?: filesDir.absolutePath
                val configPath = prefs.getString(KEY_CONFIG_PATH, "") ?: ""
                if (shouldRun && configPath.isNotBlank()) {
                    startForegroundNotification()
                    acquireWakeLock()
                    workerExecutor.execute { startVpnInternal(homeDir, configPath, "", 0L) }
                } else {
                    stopSelf()
                    return START_NOT_STICKY
                }
            }
        }
        return START_STICKY
    }

    private fun acquireWakeLock() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "WeigeVerge::VpnWakeLock")
                wakeLock?.setReferenceCounted(false)
            }
            if (wakeLock?.isHeld == false) {
                wakeLock?.acquire()
            }
        } catch (_: Exception) {
        }
    }

    private fun releaseWakeLock() {
        try {
            if (wakeLock?.isHeld == true) {
                wakeLock?.release()
            }
        } catch (_: Exception) {
        }
    }

    private fun startForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Weige Verge VPN",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            nm?.createNotificationChannel(channel)
        }

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val pendingIntent = if (launchIntent != null) {
            PendingIntent.getActivity(this, 0, launchIntent, pendingFlags)
        } else null

        val stopIntent = Intent(this, WeigeVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(this, 2, stopIntent, pendingFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notification = builder
            .setContentTitle("Weige Verge 运行中")
            .setContentText("Weige Core VPN 正在接管设备流量")
            .setSmallIcon(R.mipmap.ic_launcher)
            .apply {
                runCatching {
                    setLargeIcon(BitmapFactory.decodeResource(resources, R.mipmap.ic_launcher))
                }
            }
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null as android.graphics.drawable.Icon?,
                    "停止",
                    stopPendingIntent
                ).build()
            )
            .apply {
                if (pendingIntent != null) setContentIntent(pendingIntent)
            }
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun clearShouldRunFlag() {
        try {
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_SHOULD_RUN, false)
                .apply()
        } catch (_: Exception) {
        }
    }

    private fun resolveSecretForCore(homeDir: String, inlineSecret: String): String {
        val clean = inlineSecret.trim()
        if (clean.isNotEmpty()) return clean
        return try {
            val f = java.io.File(homeDir, ".weige_controller_secret")
            if (f.isFile) f.readText().trim() else ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun startVpnInternal(homeDir: String, configPath: String, secret: String, seq: Long) {
        var goFd = -1
        try {
            lastServiceError = null
            WeigeCoreNative.loadError?.let { loadErr ->
                clearShouldRunFlag()
                lastServiceError = loadErr
                vpnActive = false
                markCompleted(seq)
                stopVpnInternal()
                return
            }

            WeigeCoreNative.safeStopCore()
            try {
                tunInterface?.close()
            } catch (_: Exception) {
            }
            tunInterface = null

            val vpnBuilder = Builder()
                .setSession("Weige Verge")
                .setMtu(1500)
                // 与 Mihomo tunAddressPrefix (198.18.0.1/30) 对齐，避免 /16 与 fake-ip-range 冲突
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("198.18.0.2")

            // 捕获 IPv6 默认路由进 TUN：使用不与 fake-ip-range6 (fc00::/18) 重叠的 ULA 并补齐 IPv6 DNS（A3），
            // 防止双栈移动网络/Wi-Fi 下 YouTube/Google 走原生 IPv6 绕过代理或 DNS 超时
            try {
                vpnBuilder
                    .addAddress("fd00:198:18::1", 126)
                    .addRoute("::", 0)
                    .addDnsServer("fd00:198:18::2")
            } catch (_: Exception) {
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                vpnBuilder.setMetered(false)
            }

            try {
                vpnBuilder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }

            val pfd = vpnBuilder.establish()
            if (pfd == null) {
                clearShouldRunFlag()
                lastServiceError = "无法建立 Android VPN 接口，请确认已授予 VPN 权限"
                vpnActive = false
                markCompleted(seq)
                stopVpnInternal()
                return
            }

            tunInterface = pfd
            // 通过 dup + detachFd 把独立且无 fdsan 归属标记的 FD 交给 Go (sing-tun)，
            // 彻底避免 Android 10+ 上 Go 与 ParcelFileDescriptor 双重 close 触发 fdsan 闪退。
            goFd = ParcelFileDescriptor.dup(pfd.fileDescriptor).detachFd()
            WeigeCoreNative.safeSetSecret(resolveSecretForCore(homeDir, secret))
            val rc = WeigeCoreNative.safeStartCore(homeDir, configPath, goFd)
            if (rc == 0) {
                goFd = -1
                vpnActive = true
                lastServiceError = null
                markCompleted(seq)
            } else {
                clearShouldRunFlag()
                // rc == -1 / -3 / -4 时 sing-tun 尚未接管 goFd，必须由 Kotlin 侧回收；
                // rc == -2 时 Go 侧 executor.Shutdown() 已尝试释放 tun，仅重置 goFd 标记。
                if (rc != -2 && goFd >= 0) {
                    try {
                        ParcelFileDescriptor.adoptFd(goFd).close()
                    } catch (_: Exception) {
                    }
                }
                goFd = -1
                lastServiceError = WeigeCoreNative.safeGetLastError().ifBlank { "Weige Core 启动失败 ($rc)" }
                vpnActive = false
                markCompleted(seq)
                stopVpnInternal()
            }
        } catch (t: Throwable) {
            clearShouldRunFlag()
            if (goFd >= 0) {
                try {
                    ParcelFileDescriptor.adoptFd(goFd).close()
                } catch (_: Exception) {
                }
            }
            lastServiceError = t.message ?: "Android VPN 启动异常 (${t.javaClass.simpleName})"
            vpnActive = false
            markCompleted(seq)
            stopVpnInternal()
        }
    }

    private fun markCompleted(seq: Long) {
        if (seq > 0L) {
            while (true) {
                val cur = completedSeq.get()
                if (cur >= seq || completedSeq.compareAndSet(cur, seq)) break
            }
            synchronized(seqWaitLock) {
                seqWaitLock.notifyAll()
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Schedule quick self-restart check if user swipes app from recents while VPN should run
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (prefs.getBoolean(KEY_SHOULD_RUN, false) && vpnActive) {
            try {
                val restartIntent = Intent(applicationContext, WeigeVpnService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_HOME_DIR, prefs.getString(KEY_HOME_DIR, filesDir.absolutePath))
                    putExtra(EXTRA_CONFIG_PATH, prefs.getString(KEY_CONFIG_PATH, ""))
                }
                val pi = PendingIntent.getService(
                    applicationContext,
                    1,
                    restartIntent,
                    PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE
                )
                val am = getSystemService(Context.ALARM_SERVICE) as? AlarmManager
                am?.set(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + 800, pi)
            } catch (_: Exception) {
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    private fun stopVpnInternal() {
        vpnActive = false
        releaseWakeLock()
        try {
            WeigeCoreNative.safeStopCore()
        } catch (_: Throwable) {
        }
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        stopSelf()
    }

    override fun onRevoke() {
        getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_SHOULD_RUN, false).apply()
        stopVpnInternal()
        super.onRevoke()
    }

    override fun onDestroy() {
        workerExecutor.shutdownNow()
        releaseWakeLock()
        try {
            WeigeCoreNative.safeStopCore()
        } catch (_: Throwable) {
        }
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        vpnActive = false
        super.onDestroy()
    }
}
