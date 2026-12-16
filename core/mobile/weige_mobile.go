package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/metacubex/mihomo/config"
	CConst "github.com/metacubex/mihomo/constant"
	mihomoDns "github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	mihomoRoute "github.com/metacubex/mihomo/hub/route"
	mihomoListener "github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"weige-core/tsbridge"
)

type logEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

var (
	startMu       sync.Mutex
	errMu         sync.Mutex
	secretMu      sync.Mutex
	pendingSecret string
	running       atomic.Bool
	logMu         sync.Mutex
	logs          []logEntry
	logOnce       sync.Once
	lastErr       string
)

//export WeigeSetSecret
func WeigeSetSecret(secretC *C.char) {
	secretMu.Lock()
	defer secretMu.Unlock()
	if secretC == nil {
		pendingSecret = ""
	} else {
		pendingSecret = strings.TrimSpace(C.GoString(secretC))
	}
}

func setLastErr(s string) {
	errMu.Lock()
	lastErr = sanitizeErrText(s)
	errMu.Unlock()
}

func getLastErr() string {
	errMu.Lock()
	defer errMu.Unlock()
	return lastErr
}

func init() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("default resolver disabled in Weige Core")
	}
	sing_tun.InterfaceName = "Weige"
	// 使用 -tags cmfa 跳过 /data/system/packages.xml 权限受限读取，但保留本地 API 的 PATCH /configs 能力与兜底系统 DNS
	mihomoRoute.SetEmbedMode(false)
	mihomoDns.UpdateSystemDNS([]string{"223.5.5.5", "119.29.29.29"})
}

func startLogCollector() {
	logOnce.Do(func() {
		sub := log.Subscribe()
		go func() {
			for ev := range sub {
				logMu.Lock()
				logs = append(logs, logEntry{
					Timestamp: time.Now().Format("15:04:05"),
					Level:     ev.LogLevel.String(),
					Message:   sanitizeText(ev.Payload),
				})
				if len(logs) > 400 {
					logs = logs[len(logs)-400:]
				}
				logMu.Unlock()
			}
		}()
	})
}

func appendLocalLog(level, msg string) {
	logMu.Lock()
	defer logMu.Unlock()
	logs = append(logs, logEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Level:     level,
		Message:   sanitizeText(msg),
	})
	if len(logs) > 400 {
		logs = logs[len(logs)-400:]
	}
}

//export WeigeStartCore
func WeigeStartCore(homeDirC *C.char, configPathC *C.char, tunFd C.int) C.int {
	startMu.Lock()
	defer startMu.Unlock()

	startLogCollector()
	if running.Load() {
		tsbridge.Stop()
		executor.Shutdown()
		running.Store(false)
		appendLocalLog("info", "Stopping previous Weige Core instance before reload")
	}

	var homeDir string
	if homeDirC != nil {
		homeDir = C.GoString(homeDirC)
	}
	var configPath string
	if configPathC != nil {
		configPath = C.GoString(configPathC)
	}
	fd := int(tunFd)

	if homeDir != "" {
		CConst.SetHomeDir(homeDir)
	}
	if configPath != "" {
		CConst.SetConfig(configPath)
	} else {
		CConst.SetConfig(filepath.Join(CConst.Path.HomeDir(), CConst.Path.Config()))
	}

	if err := config.Init(CConst.Path.HomeDir()); err != nil {
		setLastErr(err.Error())
		appendLocalLog("error", "Init dir failed: "+sanitizeErrText(err.Error()))
		return -1
	}

	tunTaken := false
	tunOption := func(cfg *config.Config) {
		if fd > 0 {
			tunTaken = true
			cfg.General.Tun.Enable = true
			if cfg.General.Tun.Device == "" {
				cfg.General.Tun.Device = sing_tun.InterfaceName
			}
			cfg.General.Tun.Stack = CConst.TunGvisor
			cfg.General.Tun.FileDescriptor = fd
			cfg.General.Tun.AutoRoute = false
			cfg.General.Tun.AutoDetectInterface = false
			cfg.General.Tun.DNSHijack = []string{"any:53", "tcp://any:53"}
			if cfg.General.Tun.MTU == 0 {
				cfg.General.Tun.MTU = 1500
			}
		} else {
			cfg.General.Tun.Enable = false
			cfg.General.Tun.FileDescriptor = 0
		}
	}

	options := []hub.Option{tunOption}
	secretMu.Lock()
	sec := pendingSecret
	secretMu.Unlock()
	if sec != "" {
		options = append(options, hub.WithSecret(sec))
	}

	if err := hub.Parse(nil, options...); err != nil {
		executor.Shutdown()
		running.Store(false)
		setLastErr(err.Error())
		appendLocalLog("error", "Parse config failed: "+sanitizeErrText(err.Error()))
		if !tunTaken {
			// sing-tun 尚未接管 tunFd，返回 -1 通知调用方关闭该 FD
			return -1
		}
		return -2
	}

	if fd > 0 && !mihomoListener.GetTunConf().Enable {
		errMsg := "Android TUN 接口监听启动失败，请查看内核日志"
		executor.Shutdown()
		running.Store(false)
		setLastErr(errMsg)
		appendLocalLog("error", errMsg)
		return -2
	}

	running.Store(true)
	setLastErr("")
	tsbridge.Start(CConst.Path.HomeDir())
	if fd > 0 {
		appendLocalLog("info", fmt.Sprintf("Weige Core started with Android VPN tunFd=%d", fd))
	} else {
		appendLocalLog("info", "Weige Core started in local proxy mode")
	}
	return 0
}

//export WeigeStopCore
func WeigeStopCore() {
	startMu.Lock()
	defer startMu.Unlock()
	if running.Load() {
		tsbridge.Stop()
		executor.Shutdown()
		running.Store(false)
		appendLocalLog("info", "Weige Core stopped")
	}
}

//export WeigeIsRunning
func WeigeIsRunning() C.int {
	if running.Load() {
		return 1
	}
	return 0
}

//export WeigeGetLastError
func WeigeGetLastError() *C.char {
	return C.CString(getLastErr())
}

//export WeigeGetLogsJson
func WeigeGetLogsJson() *C.char {
	logMu.Lock()
	if len(logs) == 0 {
		logMu.Unlock()
		return C.CString("[]")
	}
	data, err := json.Marshal(logs)
	logMu.Unlock()
	if err != nil || len(data) == 0 {
		return C.CString("[]")
	}
	return C.CString(string(data))
}

//export WeigeClearLogs
func WeigeClearLogs() {
	logMu.Lock()
	logs = nil
	logMu.Unlock()
}

//export WeigeFreeString
func WeigeFreeString(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

func main() {}
