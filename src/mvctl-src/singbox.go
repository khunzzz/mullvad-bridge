package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const (
	tunnelTag = "mullvad"
	ssTag     = "mullvad-ss"
	// Shadowsocks obfuscation of the Mullvad client: aes-256-gcm with this fixed password
	// (tunnel-obfuscation/src/shadowsocks.rs in mullvad/mullvadvpn-app).
	ssPassword = "mullvad"
	// Peer of the tunnel's WireGuard endpoint: 127.0.0.1. With LWO the port is mvctl's own
	// forwarder (LWO_LISTEN_PORT); with Shadowsocks it is port 51820 inside the stream, i.e. the
	// relay's own WireGuard, exactly as the Mullvad client does.
	localPeerAddr = "127.0.0.1"
	localPeerPort = 51820
)

// buildConfig renders the sing-box configuration for one candidate: a SOCKS/HTTP inbound for
// Podkop, one WireGuard endpoint, and Mullvad's DNS reached from inside the tunnel.
func buildConfig(s Settings, c Candidate) (map[string]any, error) {
	mtu := 1380
	peerAddr, peerPort := localPeerAddr, localPeerPort
	var detour string
	var outbounds []any
	switch c.Method {
	case "lwo", "lwo2":
		// peer is mvctl's own forwarder
		peerPort = s.LWOListenPort
	case "quic":
		if !c.Relay.hasQUIC() {
			return nil, fmt.Errorf("relay %s has no complete QUIC configuration", c.Relay.Hostname)
		}
		peerPort, mtu = s.LWOListenPort, 1280
	case "ss":
		if len(c.Relay.SSIPv4) == 0 {
			return nil, fmt.Errorf("relay %s has no Shadowsocks address", c.Relay.Hostname)
		}
		detour, mtu = ssTag, 1280
		outbounds = append(outbounds, map[string]any{
			"type": "shadowsocks", "tag": ssTag,
			"server": c.Relay.SSIPv4[0], "server_port": s.SSPort,
			"method": "aes-256-gcm", "password": ssPassword,
		})
	case "tcp":
		peerPort, mtu = s.LWOListenPort, 1280
	case "plain":
		peerAddr, peerPort = c.Relay.IPv4, s.PlainPort
	default:
		return nil, fmt.Errorf("unknown method %q", c.Method)
	}

	if s.MTU > 0 {
		mtu = s.MTU
	}
	peer := map[string]any{
		"address": peerAddr, "port": peerPort, "public_key": c.Relay.PublicKey,
		"allowed_ips": []string{"0.0.0.0/0", "::/0"}, "persistent_keepalive_interval": 25,
	}
	endpoint := map[string]any{
		"type": "wireguard", "tag": tunnelTag, "mtu": mtu,
		"address": []string{s.wgCIDR()}, "private_key": s.WGPrivateKey, "peers": []any{peer},
	}
	if detour != "" {
		endpoint["detour"] = detour
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	host, portStr, err := net.SplitHostPort(s.SocksAddr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS_ADDR: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS_ADDR port: %v", err)
	}
	return map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{map[string]any{"type": "udp", "tag": "mullvad-dns", "server": "10.64.0.1", "detour": tunnelTag}},
			"final":   "mullvad-dns",
		},
		"inbounds":  []any{map[string]any{"type": "mixed", "tag": "bridge-in", "listen": host, "listen_port": port}},
		"endpoints": []any{endpoint},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []any{map[string]any{"inbound": "bridge-in", "action": "route", "outbound": tunnelTag}},
			"final": "direct",
		},
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o600)
}

// Child is the sing-box process of the current candidate.
type Child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func StartChild(bin, conf string) (*Child, error) {
	return StartProcess(bin, "run", "-c", conf)
}

func StartProcess(bin string, args ...string) (*Child, error) {
	cmd := exec.Command(bin, args...)
	c := &Child{cmd: cmd, done: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		c.err = cmd.Wait()
		close(c.done)
	}()
	return c, nil
}

func (c *Child) Exited() bool {
	if c == nil {
		return true
	}
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *Child) Err() string {
	if c == nil || c.err == nil {
		return "ok"
	}
	return c.err.Error()
}

func (c *Child) Stop() {
	if c == nil || c.Exited() {
		return
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

func checkConfig(bin, conf string) error {
	out, err := exec.Command(bin, "check", "-c", conf).CombinedOutput()
	if err != nil {
		s := string(out)
		if len(s) > 300 {
			s = s[len(s)-300:]
		}
		return fmt.Errorf("sing-box check: %v: %s", err, s)
	}
	return nil
}
