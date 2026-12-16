package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/updater"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"weige-core/tsbridge"

	"go.uber.org/automaxprocs/maxprocs"
)

var (
	version            bool
	testConfig         bool
	geodataMode        bool
	homeDir            string
	configFile         string
	externalController string
	secret             string
)

func init() {
	flag.StringVar(&homeDir, "d", os.Getenv("WEIGE_HOME_DIR"), "set configuration directory")
	flag.StringVar(&configFile, "f", os.Getenv("WEIGE_CONFIG_FILE"), "specify configuration file")
	flag.StringVar(&externalController, "ext-ctl", os.Getenv("WEIGE_EXTERNAL_CONTROLLER"), "override external controller address")
	flag.StringVar(&secret, "secret", os.Getenv("WEIGE_SECRET"), "override secret for RESTful API")
	flag.BoolVar(&geodataMode, "m", false, "set geodata mode")
	flag.BoolVar(&version, "v", false, "show current version of Weige Core")
	flag.BoolVar(&testConfig, "t", false, "test configuration and exit")
	flag.Parse()
}

func main() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("default resolver disabled in Weige Core")
	}

	_, _ = maxprocs.Set(maxprocs.Logger(func(string, ...any) {}))
	sing_tun.InterfaceName = "Weige"

	if version {
		fmt.Printf("Weige Core 1.0.0 (%s %s/%s with %s)\n",
			C.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		if tags := features.Tags(); len(tags) != 0 {
			fmt.Printf("Tags: %s\n", strings.Join(tags, ", "))
		}
		return
	}

	if homeDir != "" {
		if !filepath.IsAbs(homeDir) {
			currentDir, _ := os.Getwd()
			homeDir = filepath.Join(currentDir, homeDir)
		}
		C.SetHomeDir(homeDir)
	}

	if geodataMode {
		geodata.SetGeodataMode(true)
	}

	if configFile != "" {
		if !filepath.IsAbs(configFile) {
			currentDir, _ := os.Getwd()
			configFile = filepath.Join(currentDir, configFile)
		}
	} else {
		configFile = filepath.Join(C.Path.HomeDir(), C.Path.Config())
	}
	C.SetConfig(configFile)

	if err := config.Init(C.Path.HomeDir()); err != nil {
		log.Errorln("Initial configuration directory error: %s", err.Error())
		os.Exit(1)
	}

	termSign := make(chan os.Signal, 2)
	signal.Notify(termSign, syscall.SIGINT, syscall.SIGTERM)

	// 支持桌面端控制面通过关闭/写入 stdin 触发跨平台优雅退出（Windows GUI 无控制台信号或 macOS SetUID 子进程无法被普通父进程 kill 时避免泄漏 TUN/端口）
	if os.Getenv("WEIGE_GRACEFUL_STDIN") == "1" {
		go func() {
			buf := make([]byte, 64)
			for {
				n, err := os.Stdin.Read(buf)
				if err != nil || strings.Contains(strings.ToLower(string(buf[:n])), "quit") {
					select {
					case termSign <- syscall.SIGTERM:
					default:
					}
					return
				}
			}
		}()
	}

	if testConfig {
		if _, err := executor.Parse(); err != nil {
			log.Errorln("%s", err.Error())
			fmt.Printf("configuration file %s test failed\n", C.Path.Config())
			os.Exit(1)
		}
		fmt.Printf("configuration file %s test is successful\n", C.Path.Config())
		return
	}

	var options []hub.Option
	if externalController != "" {
		options = append(options, hub.WithExternalController(externalController))
	}
	if secret != "" {
		options = append(options, hub.WithSecret(secret))
	}

	if err := hub.Parse(nil, options...); err != nil {
		log.Errorln("Parse config error: %s", err.Error())
		executor.Shutdown()
		os.Exit(1)
	}

	if updater.GeoAutoUpdate() {
		updater.RegisterGeoUpdater()
	}

	log.Infoln("Weige Core started successfully")
	tsbridge.Start(C.Path.HomeDir())
	defer tsbridge.Stop()
	defer executor.Shutdown()

	<-termSign
	log.Infoln("Weige Core shutting down gracefully")
}
