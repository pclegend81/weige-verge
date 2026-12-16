package io.github.weige.verge

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONArray
import java.util.concurrent.Executors

@InvokeArg
class StartCoreArgs {
    var homeDir: String = ""
    var configPath: String = ""
    var tunEnabled: Boolean = false
    var secret: String = ""
}

@InvokeArg
class AutoLaunchArgs {
    var enabled: Boolean = false
}

@TauriPlugin
class WeigeVpnPlugin(private val activity: Activity) : Plugin(activity) {
    private val argsLock = Any()
    private val executor = Executors.newSingleThreadExecutor()
    private var pendingArgs: StartCoreArgs? = null
    private var pendingAtMs: Long = 0L

    @Command
    fun startCore(invoke: Invoke) {
        val args = invoke.parseArgs(StartCoreArgs::class.java)
        executor.execute {
            activity.getSharedPreferences(WeigeVpnService.PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(WeigeVpnService.KEY_HOME_DIR, args.homeDir)
                .putString(WeigeVpnService.KEY_CONFIG_PATH, args.configPath)
                .apply()

            WeigeCoreNative.loadError?.let { loadErr ->
                invoke.resolve(buildStatusObject(loadErr))
                return@execute
            }

            if (!args.tunEnabled) {
                stopVpnServiceAndWait()
                WeigeCoreNative.safeSetSecret(args.secret)
                val rc = WeigeCoreNative.safeStartCore(args.homeDir, args.configPath, -1)
                val err = if (rc == 0) null else WeigeCoreNative.safeGetLastError().ifBlank { "Weige Core 启动失败 ($rc)" }
                invoke.resolve(buildStatusObject(err))
                return@execute
            }

            val prepareIntent = VpnService.prepare(activity)
            if (prepareIntent != null) {
                synchronized(argsLock) {
                    val now = System.currentTimeMillis()
                    if (pendingArgs != null && (now - pendingAtMs) < 30_000L) {
                        invoke.resolve(buildStatusObject("已有待确认的系统 VPN 授权请求，请先完成弹窗授权"))
                        return@execute
                    }
                    pendingArgs = args
                    pendingAtMs = now
                }
                startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
            } else {
                val seq = launchVpnService(args)
                val finished = waitForVpnReady(seq)
                val err = when {
                    !WeigeVpnService.lastServiceError.isNullOrBlank() -> WeigeVpnService.lastServiceError
                    !finished && !WeigeVpnService.vpnActive -> "Android VPN 服务启动超时，请查看内核日志"
                    else -> null
                }
                invoke.resolve(buildStatusObject(err))
            }
        }
    }

    @ActivityCallback
    private fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        val args = synchronized(argsLock) {
            val a = pendingArgs
            pendingArgs = null
            pendingAtMs = 0L
            a
        }
        // 绝不在 UI 主线程阻塞等待，否则会导致 WeigeVpnService.onStartCommand 被主线程 Looper 饿死而超时或触发 ANR
        executor.execute {
            if (result.resultCode == Activity.RESULT_OK && args != null) {
                val seq = launchVpnService(args)
                val finished = waitForVpnReady(seq)
                val err = when {
                    !WeigeVpnService.lastServiceError.isNullOrBlank() -> WeigeVpnService.lastServiceError
                    !finished && !WeigeVpnService.vpnActive -> "Android VPN 服务启动超时，请查看内核日志"
                    else -> null
                }
                invoke.resolve(buildStatusObject(err))
            } else {
                invoke.resolve(buildStatusObject("用户取消了 VPN 授权"))
            }
        }
    }

    private fun waitForVpnReady(targetSeq: Long): Boolean {
        // 在后台工作线程等待对应 seq 的 VPN 启动完成（最多 12 秒），主线程保持完全畅通
        return WeigeVpnService.awaitSeqCompleted(targetSeq, 12_000L)
    }

    private fun launchVpnService(args: StartCoreArgs): Long {
        val seq = WeigeVpnService.requestSeq.incrementAndGet()
        val intent = Intent(activity, WeigeVpnService::class.java).apply {
            action = WeigeVpnService.ACTION_START
            putExtra(WeigeVpnService.EXTRA_HOME_DIR, args.homeDir)
            putExtra(WeigeVpnService.EXTRA_CONFIG_PATH, args.configPath)
            putExtra(WeigeVpnService.EXTRA_SECRET, args.secret)
            putExtra(WeigeVpnService.EXTRA_REQ_SEQ, seq)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            activity.startForegroundService(intent)
        } else {
            activity.startService(intent)
        }
        return seq
    }

    private fun stopVpnServiceIfRunning() {
        stopVpnServiceAndWait()
    }

    private fun stopVpnServiceAndWait() {
        try {
            if (WeigeVpnService.vpnActive) {
                val intent = Intent(activity, WeigeVpnService::class.java).apply {
                    action = WeigeVpnService.ACTION_STOP
                }
                activity.startService(intent)
            }
            for (i in 0 until 40) {
                if (!WeigeVpnService.vpnActive && !WeigeCoreNative.safeIsRunning()) break
                Thread.sleep(40)
            }
        } catch (_: Exception) {
        }
    }

    @Command
    fun stopCore(invoke: Invoke) {
        executor.execute {
            stopVpnServiceIfRunning()
            WeigeCoreNative.safeStopCore()
            invoke.resolve(buildStatusObject(null))
        }
    }

    @Command
    fun setAutoLaunch(invoke: Invoke) {
        val args = invoke.parseArgs(AutoLaunchArgs::class.java)
        activity.getSharedPreferences(WeigeVpnService.PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(WeigeVpnService.KEY_AUTO_LAUNCH, args.enabled)
            .apply()
        invoke.resolve(JSObject())
    }

    @Command
    fun isBatteryOptimizationIgnored(invoke: Invoke) {
        val ignored = isIgnoringBatteryOptimizations()
        val ret = JSObject()
        ret.put("ignored", ignored)
        invoke.resolve(ret)
    }

    @Command
    fun requestIgnoreBatteryOptimization(invoke: Invoke) {
        if (!isIgnoringBatteryOptimizations() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:${activity.packageName}")
                }
                activity.startActivity(intent)
            } catch (_: Exception) {
                try {
                    val fallback = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    activity.startActivity(fallback)
                } catch (_: Exception) {
                }
            }
        }
        val ret = JSObject()
        ret.put("ignored", isIgnoringBatteryOptimizations())
        invoke.resolve(ret)
    }

    private fun isIgnoringBatteryOptimizations(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        val pm = activity.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(activity.packageName)
    }

    @Command
    fun getStatus(invoke: Invoke) {
        invoke.resolve(buildStatusObject(WeigeVpnService.lastServiceError))
    }

    @Command
    fun getLogs(invoke: Invoke) {
        val raw = WeigeCoreNative.safeGetLogsJson()
        val arr = JSONArray(raw)
        val jsArr = JSArray()
        for (i in 0 until arr.length()) {
            jsArr.put(arr.getJSONObject(i))
        }
        val ret = JSObject()
        ret.put("logs", jsArr)
        invoke.resolve(ret)
    }

    @Command
    fun clearLogs(invoke: Invoke) {
        WeigeCoreNative.safeClearLogs()
        invoke.resolve(JSObject())
    }

    private fun buildStatusObject(err: String?): JSObject {
        val ret = JSObject()
        val (privateDnsActive, privateDnsServer) = WeigeVpnService.detectPrivateDns(activity)
        ret.put("coreRunning", WeigeCoreNative.safeIsRunning())
        ret.put("vpnActive", WeigeVpnService.vpnActive)
        ret.put("privateDnsActive", privateDnsActive)
        if (!privateDnsServer.isNullOrBlank()) {
            ret.put("privateDnsServer", privateDnsServer)
        }
        val resolvedErr = err ?: WeigeCoreNative.loadError
        if (!resolvedErr.isNullOrBlank()) {
            ret.put("lastError", resolvedErr)
        }
        return ret
    }
}
