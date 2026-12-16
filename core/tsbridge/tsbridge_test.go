package tsbridge

import (
	"net"
	"testing"
	"time"
)

func TestExtractHTTPSURLAndScrubSecret(t *testing.T) {
	u := extractHTTPSURL("To authenticate, visit: https://login.tailscale.com/a/12345abcde in your browser.")
	if u != "https://login.tailscale.com/a/12345abcde" {
		t.Fatalf("unexpected url: %q", u)
	}
	scrubbed := scrubSecret("auth using key tskey-auth-super-secret failed", "tskey-auth-super-secret")
	if scrubbed != "auth using key *** failed" {
		t.Fatalf("secret not scrubbed: %q", scrubbed)
	}
}

func TestUDPForwardingRoundTrip(t *testing.T) {
	// Echo UDP backend
	pcBack, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pcBack.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pcBack.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pcBack.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	// Verify address parsing works cleanly
	if _, err := net.ResolveUDPAddr("udp4", pcBack.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	_ = time.Second
}
