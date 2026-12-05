package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Mullvad account API as used by the official app (mullvad-api/src/device.rs,
// mullvad-api/src/access_token.rs): the account number is exchanged for a short-lived bearer
// token, and the WireGuard keys of the account are its "devices" (five at most).
const (
	mullvadAPI  = "https://api.mullvad.net"
	tokenPath   = "/auth/v1/token"
	devicesPath = "/accounts/v1/devices"
	// A public endpoint of the same host, used only to test reachability.
	relayListPath = "/app/v1/relays"
)

type Device struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pubkey      string `json:"pubkey"`
	HijackDNS   bool   `json:"hijack_dns"`
	Created     string `json:"created"`
	IPv4Address string `json:"ipv4_address"`
	IPv6Address string `json:"ipv6_address"`
}

// apiError is an answer the API gave with an error status. Anything else is a network problem.
type apiError struct {
	Status int
	Code   string
	Detail string
	Err    string
	Body   string
}

func (e *apiError) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = e.Err
	}
	if msg == "" {
		msg = strings.Join(strings.Fields(e.Body), " ")
	}
	if len(msg) > 200 {
		msg = msg[:200] + "…"
	}
	if e.Code != "" {
		return fmt.Sprintf("%s (HTTP %d %s)", msg, e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, msg)
}

type AccountClient struct {
	base string
	http *http.Client
}

func newAccountClient(proxy, base string) (*AccountClient, error) {
	if base == "" {
		base = mullvadAPI
	}
	tr := &http.Transport{TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	if proxy != "" {
		px, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("proxy address: %v", err)
		}
		if px.Scheme == "" {
			px.Scheme = "http"
		}
		tr.Proxy = http.ProxyURL(px)
	}
	return &AccountClient{base: strings.TrimRight(base, "/"), http: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

func (c *AccountClient) do(method, path, token string, body any, want int) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		var e struct {
			Detail string `json:"detail"`
			Code   string `json:"code"`
			Err    string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, &apiError{Status: resp.StatusCode, Code: e.Code, Detail: e.Detail, Err: e.Err, Body: string(raw)}
	}
	return raw, nil
}

// reachable reports whether the API host answers at all (any HTTP status counts).
func (c *AccountClient) reachable() error {
	req, err := http.NewRequest(http.MethodGet, c.base+relayListPath, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return nil
}

// token exchanges the account number for a bearer token. The number is sent, never logged.
func (c *AccountClient) token(account string) (string, error) {
	raw, err := c.do(http.MethodPost, tokenPath, "", map[string]string{"account_number": account}, http.StatusOK)
	if err != nil {
		return "", err
	}
	var t struct {
		AccessToken string `json:"access_token"`
		Expiry      string `json:"expiry"`
	}
	if err := json.Unmarshal(raw, &t); err != nil || t.AccessToken == "" {
		return "", fmt.Errorf("token answer not understood")
	}
	return t.AccessToken, nil
}

func (c *AccountClient) createDevice(token, pubkey string) (*Device, error) {
	raw, err := c.do(http.MethodPost, devicesPath, token, map[string]any{"pubkey": pubkey, "hijack_dns": false}, http.StatusCreated)
	if err != nil {
		return nil, err
	}
	var d Device
	if err := json.Unmarshal(raw, &d); err != nil || d.IPv4Address == "" {
		return nil, fmt.Errorf("device answer not understood")
	}
	return &d, nil
}

func (c *AccountClient) listDevices(token string) ([]Device, error) {
	raw, err := c.do(http.MethodGet, devicesPath, token, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var ds []Device
	if err := json.Unmarshal(raw, &ds); err != nil {
		return nil, fmt.Errorf("device list not understood")
	}
	return ds, nil
}

func (c *AccountClient) deleteDevice(token, id string) error {
	_, err := c.do(http.MethodDelete, devicesPath+"/"+url.PathEscape(id), token, nil, http.StatusNoContent)
	return err
}

// normalizeAccount accepts "1234 5678 9012 3456", "1234-5678-…" or plain digits.
func normalizeAccount(s string) (string, error) {
	s = strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(s))
	if len(s) != 16 {
		return "", fmt.Errorf("the account number has 16 digits, got %d", len(s))
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("the account number must contain digits only")
		}
	}
	return s, nil
}

func newWGKey() (privB64, pubB64 string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// pendingKey is a key generated for registration whose registration has not (yet) succeeded.
// It is kept so that a retry, or `mvctl import`, uses the same key instead of burning another
// of the account's five device slots.
type pendingKey struct {
	Pubkey     string `json:"pubkey"`
	PrivateKey string `json:"private_key"`
}

func (a *App) pendingPath() string { return filepath.Join(a.dir, "pending-key") }

func (a *App) loadPending() (*pendingKey, error) {
	raw, err := os.ReadFile(a.pendingPath())
	if err != nil {
		return nil, err
	}
	var p pendingKey
	if err := json.Unmarshal(raw, &p); err != nil || p.Pubkey == "" || p.PrivateKey == "" {
		return nil, fmt.Errorf("pending-key is corrupt; delete %s", a.pendingPath())
	}
	return &p, nil
}

func (a *App) savePending(p *pendingKey) error {
	return writeJSON(a.pendingPath(), p)
}

// setKeys writes WG_ADDRESS and WG_PRIVATE_KEY into settings.conf, replacing existing lines.
func setKeys(path, address, privKey string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	set := func(key, val string) {
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if k, _, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == key {
				lines[i] = key + "=" + val
				return
			}
		}
		lines = append(lines, key+"="+val)
	}
	set("WG_ADDRESS", address)
	set("WG_PRIVATE_KEY", privKey)
	return writeFileAtomic(path, []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n")+"\n"), 0o600)
}
