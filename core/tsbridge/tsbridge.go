package tsbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tailscale/tsnet"
)

const (
	configFileName     = "weige-ts.json"
	statusFileName     = "tsnet-status.json"
	maxUdpSessions     = 512
	udpSessionIdleTime = 90 * time.Second
)

type Config struct {
	Enabled     bool   `json:"enabled"`
	Hostname    string `json:"hostname"`
	AuthKey     string `json:"auth_key"`
	ControlURL  string `json:"control_url"`
	ListenPort  uint16 `json:"listen_port"`
	ForwardPort uint16 `json:"forward_target_port"`
}

type Status struct {
	Running   bool   `json:"running"`
	Ready     bool   `json:"ready"`
	IPv4      string `json:"ipv4,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	AuthURL   string `json:"auth_url,omitempty"`
	Error     string `json:"error,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

var (
	mu           sync.Mutex
	activeCtx    context.Context
	activeCancel context.CancelFunc
	activeSrv    *tsnet.Server
	activeTcpLn  net.Listener
	activeUdpPc  net.PacketConn
	activeDir    string
)

func writeStatus(homeDir string, st Status) {
	if homeDir == "" {
		return
	}
	st.UpdatedAt = time.Now().Unix()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	dst := filepath.Join(homeDir, statusFileName)
	tmp := fmt.Sprintf("%s.%d.tmp", dst, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(dst)
		_ = os.Rename(tmp, dst)
	}
}

func Stop() {
	mu.Lock()
	cancel := activeCancel
	srv := activeSrv
	tcpLn := activeTcpLn
	udpPc := activeUdpPc
	dir := activeDir
	activeCtx = nil
	activeCancel = nil
	activeSrv = nil
	activeTcpLn = nil
	activeUdpPc = nil
	mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	if udpPc != nil {
		_ = udpPc.Close()
	}
	if srv != nil {
		_ = srv.Close()
	}
	if dir != "" {
		writeStatus(dir, Status{Running: false, Ready: false})
	}
}

func Start(homeDir string) {
	Stop()
	if homeDir == "" {
		return
	}

	cfgPath := filepath.Join(homeDir, configFileName)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		writeStatus(homeDir, Status{Running: false, Ready: false})
		return
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		writeStatus(homeDir, Status{Running: false, Error: fmt.Sprintf("解析 Tailscale 配置失败: %v", err)})
		return
	}
	if !cfg.Enabled || cfg.ListenPort == 0 || cfg.ForwardPort == 0 {
		writeStatus(homeDir, Status{Running: false, Ready: false})
		return
	}
	hostname := strings.TrimSpace(cfg.Hostname)
	if hostname == "" {
		hostname = "weige-home"
	}

	ctx, cancel := context.WithCancel(context.Background())
	stateDir := filepath.Join(homeDir, "tsnet-server")
	_ = os.MkdirAll(stateDir, 0o700)

	directDialer := dialer.NewDialer()
	var stMu sync.Mutex
	curStatus := Status{
		Running:  true,
		Ready:    false,
		Hostname: hostname,
	}
	publish := func(mutate func(*Status)) {
		stMu.Lock()
		mutate(&curStatus)
		snap := curStatus
		stMu.Unlock()
		writeStatus(homeDir, snap)
	}
	publish(func(_ *Status) {})

	srv := &tsnet.Server{
		Dir:        stateDir,
		Hostname:   hostname,
		AuthKey:    strings.TrimSpace(cfg.AuthKey),
		ControlURL: strings.TrimSpace(cfg.ControlURL),
		SystemDialer: func(dctx context.Context, network, address string) (net.Conn, error) {
			return directDialer.DialContext(dctx, network, address)
		},
		SystemPacketListener: func(lctx context.Context, network, address string) (net.PacketConn, error) {
			return directDialer.ListenPacket(lctx, network, address, netip.AddrPort{})
		},
		ExtraRootCAs: ca.GetCertPool(),
		LookupHook: func(lctx context.Context, host string) ([]netip.Addr, error) {
			return resolver.LookupIPWithResolver(lctx, host, resolver.ProxyServerHostResolver)
		},
		UserLogf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			if u := extractHTTPSURL(msg); u != "" && strings.Contains(msg, "login") {
				publish(func(s *Status) { s.AuthURL = u })
			}
			log.Infoln("[TailscaleBridge] %s", scrubSecret(msg, cfg.AuthKey))
		},
	}

	if err := srv.Start(); err != nil {
		cancel()
		log.Warnln("[TailscaleBridge] 启动失败: %v", err)
		writeStatus(homeDir, Status{Running: false, Error: err.Error()})
		return
	}

	listenAddr := fmt.Sprintf(":%d", cfg.ListenPort)
	tcpLn, tcpErr := srv.Listen("tcp", listenAddr)
	if tcpErr != nil {
		cancel()
		_ = srv.Close()
		log.Warnln("[TailscaleBridge] 监听 TCP %s 失败: %v", listenAddr, tcpErr)
		writeStatus(homeDir, Status{Running: false, Error: tcpErr.Error()})
		return
	}

	udpPc, udpErr := srv.ListenPacket("udp", listenAddr)
	if udpErr != nil {
		log.Warnln("[TailscaleBridge] 监听 UDP %s 失败 (将仅使用 TCP): %v", listenAddr, udpErr)
	}

	mu.Lock()
	activeCtx = ctx
	activeCancel = cancel
	activeSrv = srv
	activeTcpLn = tcpLn
	activeUdpPc = udpPc
	activeDir = homeDir
	mu.Unlock()

	targetAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ForwardPort)
	go serveTCP(ctx, tcpLn, targetAddr)
	if udpPc != nil {
		go serveUDP(ctx, udpPc, targetAddr)
	}

	go func() {
		upCtx, upCancel := context.WithTimeout(ctx, 120*time.Second)
		defer upCancel()
		st, err := srv.Up(upCtx)
		if err != nil {
			if !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				log.Warnln("[TailscaleBridge] 上线失败: %v", err)
				publish(func(s *Status) { s.Error = err.Error() })
			}
			return
		}
		v4, _ := srv.TailscaleIPs()
		finalHost := hostname
		if st != nil && st.Self != nil && st.Self.HostName != "" {
			finalHost = st.Self.HostName
		}
		ipStr := ""
		if v4.IsValid() {
			ipStr = v4.String()
		}
		log.Infoln("[TailscaleBridge] 已上线: %s (%s) -> 本地 %s", finalHost, ipStr, targetAddr)
		publish(func(s *Status) {
			s.Ready = ipStr != ""
			s.IPv4 = ipStr
			s.Hostname = finalHost
			s.AuthURL = ""
			s.Error = ""
		})
	}()
}

func serveTCP(ctx context.Context, ln net.Listener, target string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(src net.Conn) {
			defer src.Close()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			dst, err := (&net.Dialer{}).DialContext(dctx, "tcp", target)
			if err != nil {
				return
			}
			defer dst.Close()
			done := make(chan struct{}, 2)
			copyPair := func(w io.Writer, r io.Reader) {
				_, _ = io.Copy(w, r)
				done <- struct{}{}
			}
			go copyPair(dst, src)
			go copyPair(src, dst)
			<-done
		}(c)
	}
}

type udpSession struct {
	upstream *net.UDPConn
	lastSeen time.Time
}

func serveUDP(ctx context.Context, pc net.PacketConn, target string) {
	raddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		return
	}
	var sessMu sync.Mutex
	sessions := make(map[string]*udpSession)

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				sessMu.Lock()
				for k, s := range sessions {
					_ = s.upstream.Close()
					delete(sessions, k)
				}
				sessMu.Unlock()
				return
			case now := <-ticker.C:
				sessMu.Lock()
				for k, s := range sessions {
					if now.Sub(s.lastSeen) > udpSessionIdleTime {
						_ = s.upstream.Close()
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	buf := make([]byte, 64*1024)
	for {
		n, peerAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		peerKey := peerAddr.String()
		sessMu.Lock()
		sess, ok := sessions[peerKey]
		if !ok {
			if len(sessions) >= maxUdpSessions {
				var oldestK string
				var oldestT time.Time
				for k, s := range sessions {
					if oldestK == "" || s.lastSeen.Before(oldestT) {
						oldestK = k
						oldestT = s.lastSeen
					}
				}
				if oldestK != "" {
					_ = sessions[oldestK].upstream.Close()
					delete(sessions, oldestK)
				}
			}
			up, err := net.DialUDP("udp4", nil, raddr)
			if err != nil {
				sessMu.Unlock()
				continue
			}
			sess = &udpSession{upstream: up, lastSeen: time.Now()}
			sessions[peerKey] = sess
			go func(k string, clientAddr net.Addr, conn *net.UDPConn) {
				rbuf := make([]byte, 64*1024)
				for {
					rn, err := conn.Read(rbuf)
					if err != nil {
						sessMu.Lock()
						if cur, exists := sessions[k]; exists && cur.upstream == conn {
							delete(sessions, k)
						}
						sessMu.Unlock()
						_ = conn.Close()
						return
					}
					sessMu.Lock()
					if cur, exists := sessions[k]; exists {
						cur.lastSeen = time.Now()
					}
					sessMu.Unlock()
					_, _ = pc.WriteTo(rbuf[:rn], clientAddr)
				}
			}(peerKey, peerAddr, up)
		} else {
			sess.lastSeen = time.Now()
		}
		sessMu.Unlock()
		_, _ = sess.upstream.Write(buf[:n])
	}
}

func extractHTTPSURL(s string) string {
	idx := strings.Index(s, "https://")
	if idx < 0 {
		return ""
	}
	rest := s[idx:]
	end := strings.IndexAny(rest, " \r\n\t\"'<>")
	if end >= 0 {
		rest = rest[:end]
	}
	return rest
}

func scrubSecret(msg, secret string) string {
	clean := strings.TrimSpace(secret)
	if clean != "" {
		msg = strings.ReplaceAll(msg, clean, "***")
	}
	return msg
}
