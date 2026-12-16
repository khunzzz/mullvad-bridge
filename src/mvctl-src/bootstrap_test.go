package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exampleRelay() Relay {
	return Relay{Hostname: "xx-test-demo-001", Active: true, IPv4: "192.0.2.11", CountryCode: "XX", PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
}

func TestMissingCacheGuidance(t *testing.T) {
	_, err := loadSnapshot(filepath.Join(t.TempDir(), "relays-snapshot.json"))
	if err == nil || !strings.Contains(err.Error(), "mvctl bootstrap") {
		t.Fatalf("missing install instructions: %v", err)
	}
}

func TestOfflineBootstrap(t *testing.T) {
	dir := t.TempDir()
	path, src := filepath.Join(dir, "relays-snapshot.json"), filepath.Join(dir, "import.json")
	body, err := json.Marshal(Snapshot{Relays: []Relay{exampleRelay()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := importSnapshot(path, src); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("not private: %v %v", info, err)
	}
	snap, err := loadSnapshot(path)
	if err != nil || len(resolve(snap, "xx", 1)) != 1 {
		t.Fatalf("not usable: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte("{"), []byte(`{"relays":[]}`), bytes.Replace(body, []byte("192.0.2.11"), []byte("bad"), 1), bytes.Replace(body, []byte(exampleRelay().PublicKey), []byte("bad"), 1), bytes.Replace(body, []byte("true"), []byte("false"), 1), append(body, bytes.Repeat([]byte(" "), 8<<20)...)} {
		if err := os.WriteFile(src, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if err := importSnapshot(path, src); err == nil {
			t.Fatal("accepted invalid input")
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatal("cache changed on failure")
		}
	}
}

func TestInstallDownload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "relays-snapshot.json")
	relay := exampleRelay()
	raw := apiRelays{Locations: map[string]apiLocation{"xx-test": {City: "Example"}}}
	for i := 0; i < 50; i++ {
		raw.Wireguard.Relays = append(raw.Wireguard.Relays, apiRelay{Hostname: relay.Hostname, Active: true, IPv4: relay.IPv4, PubKey: relay.PublicKey, Location: "xx-test"})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_ = json.NewEncoder(w).Encode(raw)
		case "/invalid":
			_, _ = w.Write([]byte(`{}`))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			http.Error(w, "down", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	if err := downloadSnapshot(path, srv.Client(), srv.URL+"/ok"); err != nil {
		t.Fatal(err)
	}
	if snap, err := loadSnapshot(path); err != nil || len(snap.Relays) != 50 {
		t.Fatalf("download: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/down", "/invalid", "/redirect"} {
		if err := downloadSnapshot(path, srv.Client(), srv.URL+route); err == nil {
			t.Fatalf("accepted %s", route)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatal("overwrote cache")
		}
	}
}
