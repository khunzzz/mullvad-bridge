package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func readCatalog(r io.Reader) ([]byte, error) {
	const limit = 8 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("relay list exceeds 8 MiB")
	}
	return b, nil
}

// Only an explicit bootstrap may fetch outside the tunnel. Scheduled refresh
// uses the caller's bridge transport and never retries with a direct client.
func downloadSnapshot(path string, client *http.Client, endpoint string) error {
	cl := *client
	cl.Timeout = 45 * time.Second
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := cl.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay API: HTTP %d", resp.StatusCode)
	}
	raw, err := readCatalog(resp.Body)
	if err != nil {
		return err
	}
	snap, err := normalizeAPI(raw)
	if err != nil {
		return err
	}
	return saveSnapshot(path, snap)
}

// Offline input is the normalized format from relay-info.py --snapshot.
func importSnapshot(path, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := readCatalog(f)
	if err != nil {
		return err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	return saveSnapshot(path, &snap)
}

func saveSnapshot(path string, snap *Snapshot) error {
	active := false
	for i, r := range snap.Relays {
		ip, err := netip.ParseAddr(r.IPv4)
		key, keyErr := base64.StdEncoding.DecodeString(r.PublicKey)
		if strings.TrimSpace(r.Hostname) == "" || err != nil || !ip.Is4() || keyErr != nil || len(key) != 32 {
			return fmt.Errorf("invalid relay at index %d", i)
		}
		active = active || r.Active
	}
	if !active {
		return errors.New("no active relays in snapshot")
	}
	// Same directory for atomic rename; unique 0600 file even during refresh.
	f, err := os.CreateTemp(filepath.Dir(path), ".relays-snapshot-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(snap)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
