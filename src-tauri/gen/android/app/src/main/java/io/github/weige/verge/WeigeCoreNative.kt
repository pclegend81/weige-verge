package io.github.weige.verge

object WeigeCoreNative {
    @Volatile
    var loadError: String? = null
        private set

    init {
        try {
            System.loadLibrary("weige_core")
            loadError = null
        } catch (t: Throwable) {
            loadError = "无法加载 libweige_core.so: ${t.message ?: t.javaClass.simpleName}"
        }
    }

    external fun setSecret(secret: String)
    external fun startCore(homeDir: String, configPath: String, tunFd: Int): Int
    external fun stopCore()
    external fun isRunning(): Boolean
    external fun getLastError(): String
    external fun getLogsJson(): String
    external fun clearLogs()

    fun safeSetSecret(secret: String) {
        if (loadError != null) return
        try {
            setSecret(secret)
        } catch (_: Throwable) {
        }
    }

    fun safeStartCore(homeDir: String, configPath: String, tunFd: Int): Int {
        if (loadError != null) return -4
        return try {
            startCore(homeDir, configPath, tunFd)
        } catch (t: Throwable) {
            loadError = "JNI startCore 异常: ${t.message ?: t.javaClass.simpleName}"
            -4
        }
    }

    fun safeStopCore() {
        if (loadError != null) return
        try {
            stopCore()
        } catch (_: Throwable) {
        }
    }

    fun safeIsRunning(): Boolean {
        if (loadError != null) return false
        return try {
            isRunning()
        } catch (_: Throwable) {
            false
        }
    }

    fun safeGetLastError(): String {
        loadError?.let { return it }
        return try {
            getLastError()
        } catch (t: Throwable) {
            t.message ?: "读取内核错误失败"
        }
    }

    fun safeGetLogsJson(): String {
        if (loadError != null) return "[]"
        return try {
            getLogsJson()
        } catch (_: Throwable) {
            "[]"
        }
    }

    fun safeClearLogs() {
        if (loadError != null) return
        try {
            clearLogs()
        } catch (_: Throwable) {
        }
    }
}
