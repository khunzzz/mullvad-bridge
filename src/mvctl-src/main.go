// Command mvctl keeps a Mullvad WireGuard tunnel up on an OpenWrt router without the Mullvad app.
//
// It plays the part of the Mullvad client's connection manager for the relays that can be reached
// with reproducible obfuscation:
//
//	location (country / city / server) -> candidate relays
//	each relay: try LWO v2 and v1 (UDP 53), QUIC/MASQUE (UDP 443), Shadowsocks (UDP 443),
//	UDP-over-TCP (TCP 5001), then plain WireGuard; the first answering candidate wins
//	the winner is re-checked periodically; when it stops answering, the next candidate is used
//
// mvctl generates the sing-box config for one candidate at a time, runs sing-box as a child
// process, runs the obfuscating UDP forwarder for LWO itself, and supervises masque-forwarder for QUIC.
package main

import (
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const version = "2.6.0-dev"

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("executable path: %v", err)
	}
	dir := filepath.Dir(exe)
	runDir := "/var/run/mullvad-bridge"
	var proxy, apiBase string

	var cmd []string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-dir":
			i++
			if i >= len(args) {
				fatalf("-dir needs a value")
			}
			dir = args[i]
		case "-run":
			i++
			if i >= len(args) {
				fatalf("-run needs a value")
			}
			runDir = args[i]
		case "-proxy":
			i++
			if i >= len(args) {
				fatalf("-proxy needs a value")
			}
			proxy = args[i]
		case "-api":
			i++
			if i >= len(args) {
				fatalf("-api needs a value")
			}
			apiBase = args[i]
		default:
			cmd = append(cmd, args[i])
		}
	}
	if len(cmd) == 0 || cmd[0] == "help" || cmd[0] == "-h" || cmd[0] == "--help" {
		usage()
		return
	}

	a := &App{dir: dir, runDir: runDir, proxy: proxy, apiBase: apiBase}
	switch cmd[0] {
	case "bootstrap":
		_, path, _, _, _, _ := a.paths()
		switch {
		case len(cmd) == 1:
			err = downloadSnapshot(path, &http.Client{}, relayAPI)
		case len(cmd) == 2 && cmd[1] != "":
			err = importSnapshot(path, cmd[1])
		default:
			fatalf("usage: mvctl bootstrap [snapshot-file]")
		}
		if err != nil {
			fatalf("bootstrap: %v; for offline setup use mvctl bootstrap <snapshot-file>", err)
		}
		fmt.Println("relay cache installed:", path)
	case "run":
		a.run()
	case "status":
		a.status()
	case "check":
		a.check()
	case "set":
		if len(cmd) != 2 {
			fatalf("usage: mvctl set <country|country-city|hostname>")
		}
		a.setLocation(cmd[1])
	case "register":
		if len(cmd) != 2 {
			fatalf("usage: mvctl register <account number>")
		}
		a.register(cmd[1])
	case "import":
		if len(cmd) != 2 {
			fatalf("usage: mvctl import '<device JSON>'   (or: mvctl import file | mvctl import -)")
		}
		a.importDevice(cmd[1])
	case "devices":
		if len(cmd) != 2 {
			fatalf("usage: mvctl devices <account number>")
		}
		a.listDevices(cmd[1])
	case "unregister":
		if len(cmd) != 2 {
			fatalf("usage: mvctl unregister <account number>")
		}
		a.unregister(cmd[1])
	case "locations":
		arg := ""
		if len(cmd) > 1 {
			arg = cmd[1]
		}
		a.listLocations(arg)
	case "relays":
		arg := ""
		if len(cmd) > 1 {
			arg = cmd[1]
		}
		a.listRelays(arg)
	case "plan":
		a.showPlan()
	case "version":
		fmt.Println("mvctl", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Printf(`mvctl %s — Mullvad WireGuard tunnel manager for OpenWrt (no Mullvad app)

  mvctl bootstrap              download the public relay list before starting the tunnel
  mvctl bootstrap <file>       install a trusted local relay snapshot without network access
  mvctl register <account>     create this router's WireGuard key on your Mullvad account and
                               save it to settings.conf (the account number is not stored)
  mvctl devices <account>      keys registered on the account
  mvctl unregister <account>   remove this router's key from the account
  mvctl import '<JSON>'        finish a registration started elsewhere (printed by mvctl register)
  mvctl run                    supervise the tunnel (started by /etc/init.d/mullvad-bridge)
  mvctl status                 current state: relay, method, exit IP, last errors
  mvctl check                  status + one in-tunnel HTTP check right now
  mvctl set <location>         switch location: country (se), city (se-sto) or server (see mvctl relays)
  mvctl locations [cc]         countries with usable relays; with a country code lists its cities
  mvctl relays <location>      relays of a location and the methods available on each
  mvctl plan                   candidate order the supervisor would try right now

Settings: settings.conf next to the binary (WG_ADDRESS, WG_PRIVATE_KEY, LOCATION, METHODS, ...).
`, version)
}

func fatalf(format string, v ...any) {
	fmt.Fprintf(os.Stderr, "mvctl: "+format+"\n", v...)
	os.Exit(1)
}

// wgPublicKey derives the WireGuard public key of a base64 private key.
func wgPublicKey(privB64 string) ([]byte, []byte, error) {
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err = enc.DecodeString(privB64); err == nil {
			break
		}
	}
	if err != nil || len(raw) != 32 {
		return nil, nil, fmt.Errorf("WG_PRIVATE_KEY must be a base64 32-byte key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("WG_PRIVATE_KEY: %v", err)
	}
	return raw, priv.PublicKey().Bytes(), nil
}

func sleep(d time.Duration) {
	time.Sleep(d)
}
