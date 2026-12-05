package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// fakeMullvadAPI implements the account calls the way mullvad-api/src/device.rs uses them.
type fakeMullvadAPI struct {
	mu       sync.Mutex
	account  string
	requests []string
	devices  []Device
	next     int
	failWith int // if non-zero, create answers with this status
	srv      *httptest.Server
}

func newFakeAPI(t *testing.T, account string) *fakeMullvadAPI {
	f := &fakeMullvadAPI{account: account, next: 1}
	mux := http.NewServeMux()
	mux.HandleFunc(relayListPath, func(w http.ResponseWriter, r *http.Request) {
		f.rec("GET " + r.URL.Path)
		_, _ = io.WriteString(w, `{"wireguard":{"relays":[]}}`)
	})
	mux.HandleFunc(tokenPath, func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.rec(fmt.Sprintf("POST %s account_number=%s", r.URL.Path, b["account_number"]))
		if b["account_number"] != f.account {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code":"INVALID_ACCOUNT","error":"Bad account number"}`)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"***","expiry":"2026-12-05T00:00:00Z"}`)
	})
	mux.HandleFunc(devicesPath, func(w http.ResponseWriter, r *http.Request) {
		f.rec(fmt.Sprintf("%s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization")))
		if r.Header.Get("Authorization") != "Bearer ***" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"detail":"Authentication credentials were not provided.","code":"NOT_AUTHENTICATED"}`)
			return
		}
		switch r.Method {
		case http.MethodPost:
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			if hd, ok := b["hijack_dns"].(bool); !ok || hd {
				t.Errorf("create body must carry hijack_dns=false, got %v", b)
			}
			if f.failWith != 0 {
				w.WriteHeader(f.failWith)
				_, _ = io.WriteString(w, `{"code":"KEY_LIMIT_REACHED","error":"Too many public keys connected to the account"}`)
				return
			}
			d := Device{ID: fmt.Sprintf("dev-%d", f.next), Name: "openwrt", Pubkey: b["pubkey"].(string),
				IPv4Address: "198.51.100.13/32", IPv6Address: "2001:db8::7/128", Created: "2026-12-04T18:00:00Z"}
			f.next++
			f.devices = append(f.devices, d)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(d)
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(f.devices)
		}
	})
	mux.HandleFunc(devicesPath+"/", func(w http.ResponseWriter, r *http.Request) { // DELETE /devices/{id}
		f.rec(fmt.Sprintf("%s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization")))
		if r.Method != http.MethodDelete || r.Header.Get("Authorization") != "Bearer ***" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, devicesPath+"/")
		for i := range f.devices {
			if f.devices[i].ID == id {
				f.devices = append(f.devices[:i], f.devices[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"code":"NOT_FOUND"}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMullvadAPI) rec(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, s)
}

func (f *fakeMullvadAPI) seen() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.requests, "\n")
}

func testApp(t *testing.T, api string) *App {
	dir := t.TempDir()
	a := &App{dir: dir, runDir: dir + "/run", apiBase: api}
	if err := os.MkdirAll(a.runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	settings := "WG_ADDRESS=REPLACE_ADDRESS\nWG_PRIVATE_KEY=REPLACE_PRIVATE_KEY\nLOCATION=se\n"
	if err := os.WriteFile(a.dir+"/settings.conf", []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNormalizeAccount(t *testing.T) {
	for in, want := range map[string]string{"1234 5678 9012 3456": "1234567890123456", "1234-5678-9012-3456": "1234567890123456", "1234567890123456": "1234567890123456"} {
		got, err := normalizeAccount(in)
		if err != nil || got != want {
			t.Fatalf("normalizeAccount(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "1234", "123456789012345a", "12345678901234567"} {
		if _, err := normalizeAccount(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestRegisterFlow(t *testing.T) {
	const acct = "1234567890123456"
	f := newFakeAPI(t, acct)
	a := testApp(t, f.srv.URL)
	settingsPath := a.dir + "/settings.conf"

	pub, priv, reused, err := a.keyForRegistration(settingsPath)
	if err != nil || reused || priv == "" || pub == "" {
		t.Fatalf("keyForRegistration: %v", err)
	}
	if _, derived, err := wgPublicKey(priv); err != nil || base64.StdEncoding.EncodeToString(derived) != pub {
		t.Fatalf("pending key pair does not match: %v", err)
	}
	// A second call reuses the pending key instead of generating another one.
	pub2, _, reused2, err := a.keyForRegistration(settingsPath)
	if err != nil || !reused2 || pub2 != pub {
		t.Fatalf("pending key not reused: %v %q %q", err, pub, pub2)
	}
	// A key that is already in settings.conf is never replaced silently.
	if err := os.Remove(a.pendingPath()); err != nil {
		t.Fatal(err)
	}
	_ = setKeys(settingsPath, "198.51.100.10/32", priv)
	if _, _, _, err := a.keyForRegistration(settingsPath); err == nil {
		t.Fatal("no refusal although settings.conf already has a key")
	}
	_ = setKeys(settingsPath, "REPLACE_ADDRESS", "REPLACE_PRIVATE_KEY")
	pub, priv, _, err = a.keyForRegistration(settingsPath) // fresh pending key again
	if err != nil {
		t.Fatal(err)
	}

	c, label, err := a.clientVia()
	if err != nil || label != "directly" {
		t.Fatalf("clientVia: %v %q", err, label)
	}
	tok, err := c.token(acct)
	if err != nil || tok != "***" {
		t.Fatalf("token: %v %q", err, tok)
	}
	dev, err := c.createDevice(tok, pub)
	if err != nil || dev.IPv4Address != "198.51.100.13/32" || dev.ID != "dev-1" {
		t.Fatalf("createDevice: %v %+v", err, dev)
	}
	if err := setKeys(settingsPath, dev.IPv4Address, priv); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(settingsPath)
	s, err := parseSettings(string(raw))
	if err != nil || s.WGAddress != "198.51.100.13/32" || s.WGPrivateKey != priv || s.Location != "se" {
		t.Fatalf("settings after register:\n%s\n%v", raw, err)
	}

	// The API's own errors must surface with status and code, and must not look like network errors.
	other := newFakeAPI(t, "9999999999999999")
	cOther, _, err := (&App{apiBase: other.srv.URL}).clientVia()
	if err != nil {
		t.Fatal(err)
	}
	_, err = cOther.token(acct)
	var ae *apiError
	if err == nil || !errors.As(err, &ae) || ae.Code != "INVALID_ACCOUNT" || ae.Status != 400 || isNetwork(err) {
		t.Fatalf("expected an API error for a wrong account, got %v", err)
	}
	f.mu.Lock()
	f.failWith = http.StatusBadRequest
	f.mu.Unlock()
	if _, err := c.createDevice("***", pub); err == nil || !strings.Contains(err.Error(), "KEY_LIMIT_REACHED") {
		t.Fatalf("expected KEY_LIMIT_REACHED, got %v", err)
	}
	f.mu.Lock()
	f.failWith = 0
	f.mu.Unlock()

	ds, err := c.listDevices(tok)
	if err != nil || len(ds) != 1 || ds[0].Pubkey != pub {
		t.Fatalf("listDevices: %v %+v", err, ds)
	}
	if err := c.deleteDevice(tok, "nope"); err == nil {
		t.Fatal("deleting an unknown device must fail")
	}
	if err := c.deleteDevice(tok, ds[0].ID); err != nil {
		t.Fatalf("deleteDevice: %v", err)
	}

	for _, w := range []string{
		"GET " + relayListPath,
		"POST " + tokenPath + " account_number=" + acct,
		"POST " + devicesPath + ` auth="Bearer ***"`,
		"GET " + devicesPath + ` auth="Bearer ***"`,
		"DELETE " + devicesPath + "/dev-1 auth=\"Bearer ***\"",
	} {
		if !strings.Contains(f.seen(), w) {
			t.Fatalf("request %q missing in:\n%s", w, f.seen())
		}
	}
}

func TestImportUsesPendingKey(t *testing.T) {
	a := testApp(t, "")
	settingsPath := a.dir + "/settings.conf"
	pub, priv, _, err := a.keyForRegistration(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	// A device that belongs to some other key must be refused.
	err = a.applyImported(settingsPath, Device{ID: "x", Pubkey: "other", IPv4Address: "198.51.100.11/32"})
	if err == nil || !strings.Contains(err.Error(), "another public key") {
		t.Fatalf("foreign device accepted: %v", err)
	}
	// The device for our key is accepted, with or without the pubkey in the JSON.
	if err := a.applyImported(settingsPath, Device{ID: "x", Name: "openwrt", Pubkey: pub, IPv4Address: "198.51.100.15/32"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(settingsPath)
	s, err := parseSettings(string(raw))
	if err != nil || s.WGAddress != "198.51.100.15/32" || s.WGPrivateKey != priv {
		t.Fatalf("settings after import:\n%s\n%v", raw, err)
	}
	if _, err := os.Stat(a.pendingPath()); !os.IsNotExist(err) {
		t.Fatalf("pending key must be removed after import: %v", err)
	}
	if err := a.applyImported(settingsPath, Device{IPv4Address: "198.51.100.10/32"}); err == nil {
		t.Fatal("import without a pending key accepted")
	}
}

func TestUnreachableAPI(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close() // nothing listens there any more
	_, _, err := (&App{apiBase: base}).clientVia()
	if err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("expected unreachable, got %v", err)
	}
}
