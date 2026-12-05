package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// keyForRegistration returns the key to register: a pending one if there is any, otherwise a
// fresh one (saved as pending). It refuses to silently replace a key that is already in use.
func (a *App) keyForRegistration(settingsPath string) (pub, priv string, reused bool, err error) {
	if p, e := a.loadPending(); e == nil {
		return p.Pubkey, p.PrivateKey, true, nil
	} else if !os.IsNotExist(e) {
		return "", "", false, e
	}
	if raw, e := os.ReadFile(settingsPath); e == nil {
		if s, e := parseSettings(string(raw)); e == nil && strings.TrimSpace(s.WGPrivateKey) != "" {
			if _, _, kerr := wgPublicKey(s.WGPrivateKey); kerr == nil {
				return "", "", false, errors.New("settings.conf already holds a WireGuard key; run `mvctl unregister <account>` first, or set WG_PRIVATE_KEY=REPLACE_PRIVATE_KEY to force a new one")
			}
		}
	}
	priv, pub, err = newWGKey()
	if err != nil {
		return "", "", false, err
	}
	if err := a.savePending(&pendingKey{Pubkey: pub, PrivateKey: priv}); err != nil {
		return "", "", false, fmt.Errorf("save pending key: %w", err)
	}
	return pub, priv, false, nil
}

// clientVia reaches the API directly, or through the proxy given with -proxy, or through the
// local bridge (useful when re-registering while a tunnel is already up).
func (a *App) clientVia() (*AccountClient, string, error) {
	tries := []string{"", "http://" + defaultSettings().SocksAddr}
	if a.proxy != "" {
		tries = []string{a.proxy}
	}
	var last error
	for _, px := range tries {
		c, err := newAccountClient(px, a.apiBase)
		if err != nil {
			return nil, "", err
		}
		err = c.reachable()
		label := "directly"
		if px != "" {
			label = "through " + px
		}
		if err == nil {
			return c, label, nil
		}
		last = err
	}
	return nil, "", fmt.Errorf("api.mullvad.net is not reachable from this router (%v)", shorten(last.Error()))
}

func (a *App) register(account string) {
	settingsPath, _, _, _, _, _ := a.paths()
	acct, err := normalizeAccount(account)
	if err != nil {
		fatalf("%v", err)
	}
	pub, priv, reused, err := a.keyForRegistration(settingsPath)
	if err != nil {
		fatalf("%v", err)
	}
	if !reused {
		fmt.Printf("generated a WireGuard key for this router (public key %s)\n", pub)
	}
	c, label, err := a.clientVia()
	if err != nil {
		a.printManualRecipe(acct, pub, err)
		os.Exit(1)
	}
	tok, err := c.token(acct)
	if err != nil {
		if isNetwork(err) {
			a.printManualRecipe(acct, pub, err)
			os.Exit(1)
		}
		fatalf("Mullvad API: %v", err)
	}
	dev, err := c.createDevice(tok, pub)
	if err != nil {
		fatalf("Mullvad API: %v (the key is kept for a retry)", err)
	}
	if err := setKeys(settingsPath, dev.IPv4Address, priv); err != nil {
		fatalf("write %s: %v", settingsPath, err)
	}
	_ = os.Remove(a.pendingPath())
	fmt.Printf("registered this router on your account %s\n", label)
	fmt.Printf("  device  : %s (%s)\n", dev.Name, dev.ID)
	fmt.Printf("  address : %s  %s\n", dev.IPv4Address, dev.IPv6Address)
	fmt.Printf("  key     : saved to %s (WG_ADDRESS, WG_PRIVATE_KEY)\n", settingsPath)
	if isFile(a.runDir + "/pid") {
		fmt.Println("next: service mullvad-bridge restart")
	} else {
		fmt.Println("next: service mullvad-bridge enable && service mullvad-bridge start")
	}
}

// printManualRecipe explains how to register the pending key from a device that can reach
// the API, and how to bring the answer back with `mvctl import`.
func (a *App) printManualRecipe(acct, pub string, cause error) {
	fmt.Fprintf(os.Stderr, "mvctl: %v\n", cause)
	fmt.Printf(`
The key is kept as %s. Register it from a device that can reach api.mullvad.net
(for example the phone with Mullvad connected), then bring the answer back.

  TOKEN=$(curl -s -X POST https://api.mullvad.net/auth/v1/token -H 'Content-Type: application/json' \
       -d '{"account_number":"%s"}' | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
  curl -s -X POST https://api.mullvad.net/accounts/v1/devices -H "Authorization: Bearer $TOKEN" \
       -H 'Content-Type: application/json' -d '{"pubkey":"%s","hijack_dns":false}'

Then on the router, with the printed JSON:

  mvctl import '<JSON>'
`, a.pendingPath(), acct, pub)
}

func isNetwork(err error) bool {
	var ae *apiError
	return !errors.As(err, &ae)
}

func (a *App) importDevice(arg string) {
	settingsPath, _, _, _, _, _ := a.paths()
	var data []byte
	var err error
	switch {
	case arg == "-":
		data, err = io.ReadAll(os.Stdin)
	case isFile(arg):
		data, err = os.ReadFile(arg)
	default:
		data = []byte(arg)
	}
	if err != nil {
		fatalf("read: %v", err)
	}
	var d Device
	if err := json.Unmarshal(data, &d); err != nil || d.IPv4Address == "" {
		fatalf("that is not the device JSON from the API (it needs \"ipv4_address\")")
	}
	if err := a.applyImported(settingsPath, d); err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("saved: WG_ADDRESS=%s (device %s)\n", d.IPv4Address, d.Name)
	fmt.Println("next: service mullvad-bridge restart")
}

// applyImported stores the address of a device registered elsewhere together with the pending
// key it was registered for.
func (a *App) applyImported(settingsPath string, d Device) error {
	p, err := a.loadPending()
	if err != nil {
		return fmt.Errorf("no pending key (%v): run `mvctl register <account>` on this router first", err)
	}
	if d.Pubkey != "" && d.Pubkey != p.Pubkey {
		return fmt.Errorf("that device belongs to another public key; register this router's key instead: %s", p.Pubkey)
	}
	if err := setKeys(settingsPath, d.IPv4Address, p.PrivateKey); err != nil {
		return fmt.Errorf("write %s: %w", settingsPath, err)
	}
	return os.Remove(a.pendingPath())
}

func (a *App) listDevices(account string) {
	acct, err := normalizeAccount(account)
	if err != nil {
		fatalf("%v", err)
	}
	c, _, err := a.clientVia()
	if err != nil {
		fatalf("%v", err)
	}
	tok, err := c.token(acct)
	if err != nil {
		fatalf("Mullvad API: %v", err)
	}
	ds, err := c.listDevices(tok)
	if err != nil {
		fatalf("Mullvad API: %v", err)
	}
	fmt.Printf("%d of 5 key(s) on the account:\n  created               name                 address          public key\n", len(ds))
	for _, d := range ds {
		fmt.Printf("  %-21s%-21s%-17s%s…\n", d.Created[:min(19, len(d.Created))], d.Name, d.IPv4Address, d.Pubkey[:min(12, len(d.Pubkey))])
	}
}

func (a *App) unregister(account string) {
	settingsPath, _, _, _, _, _ := a.paths()
	acct, err := normalizeAccount(account)
	if err != nil {
		fatalf("%v", err)
	}
	var pub string
	if p, e := a.loadPending(); e == nil {
		pub = p.Pubkey
	} else if raw, e := os.ReadFile(settingsPath); e == nil {
		if s, e := parseSettings(string(raw)); e == nil {
			if _, pk, kerr := wgPublicKey(s.WGPrivateKey); kerr == nil {
				pub = base64.StdEncoding.EncodeToString(pk)
			}
		}
	}
	if pub == "" {
		fatalf("this router has no WireGuard key to look for (WG_ADDRESS/WG_PRIVATE_KEY not set)")
	}
	c, _, err := a.clientVia()
	if err != nil {
		fatalf("%v", err)
	}
	tok, err := c.token(acct)
	if err != nil {
		fatalf("Mullvad API: %v", err)
	}
	ds, err := c.listDevices(tok)
	if err != nil {
		fatalf("Mullvad API: %v", err)
	}
	var mine *Device
	for i := range ds {
		if ds[i].Pubkey == pub {
			mine = &ds[i]
		}
	}
	if mine == nil {
		fatalf("this router's key is not registered on the account")
	}
	if err := c.deleteDevice(tok, mine.ID); err != nil {
		fatalf("Mullvad API: %v", err)
	}
	if err := setKeys(settingsPath, "REPLACE_ADDRESS", "REPLACE_PRIVATE_KEY"); err != nil {
		fatalf("write %s: %v", settingsPath, err)
	}
	_ = os.Remove(a.pendingPath())
	fmt.Printf("removed device %s (%s) from the account; WG_ADDRESS/WG_PRIVATE_KEY reset in settings.conf\n", mine.Name, mine.IPv4Address)
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
