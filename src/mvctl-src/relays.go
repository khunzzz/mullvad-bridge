package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// Relay is one WireGuard relay in the normalized relay list (snapshot format).
type QuicFeature struct {
	AddrIn []string `json:"addr_in"`
	Token  string   `json:"token"`
	Domain string   `json:"domain"`
}

type Relay struct {
	Hostname    string       `json:"hostname"`
	Active      bool         `json:"active"`
	IPv4        string       `json:"ipv4"`
	PublicKey   string       `json:"public_key"`
	Features    []string     `json:"features"`
	SSIPv4      []string     `json:"ss_ipv4"`
	QUIC        *QuicFeature `json:"quic,omitempty"`
	CountryCode string       `json:"country_code"`
	Country     string       `json:"country"`
	City        string       `json:"city"`
}

// Snapshot is the normalized relay list, as written by relay-info.py --snapshot or refreshed by mvctl.
type Snapshot struct {
	Source       string   `json:"_source"`
	Fetched      string   `json:"_fetched"`
	PortRanges   [][2]int `json:"port_ranges"`
	SSPortRanges [][2]int `json:"shadowsocks_port_ranges"`
	Relays       []Relay  `json:"relays"`
}

// Raw API format of https://api.mullvad.net/app/v1/relays.
type apiLocation struct {
	Country string  `json:"country"`
	City    string  `json:"city"`
	Lat     float64 `json:"latitude"`
}

type apiFeatures struct {
	Names []string
	QUIC  *QuicFeature
}

func (f *apiFeatures) UnmarshalJSON(raw []byte) error {
	switch {
	case string(raw) == "null":
		*f = apiFeatures{}
		return nil
	case len(raw) > 0 && raw[0] == '[':
		return json.Unmarshal(raw, &f.Names)
	case len(raw) > 0 && raw[0] == '{':
		var features map[string]json.RawMessage
		if err := json.Unmarshal(raw, &features); err != nil {
			return err
		}
		f.Names = make([]string, 0, len(features))
		for name, value := range features {
			f.Names = append(f.Names, name)
			if name == "quic" {
				var quic QuicFeature
				if err := json.Unmarshal(value, &quic); err != nil {
					return fmt.Errorf("quic feature: %w", err)
				}
				f.QUIC = &quic
			}
		}
		sort.Strings(f.Names)
		return nil
	default:
		return fmt.Errorf("unsupported features value %s", raw)
	}
}

type apiRelay struct {
	Hostname string      `json:"hostname"`
	Active   bool        `json:"active"`
	IPv4     string      `json:"ipv4_addr_in"`
	PubKey   string      `json:"public_key"`
	Features apiFeatures `json:"features"`
	SSExtra  []string    `json:"shadowsocks_extra_addr_in"`
	Location string      `json:"location"`
}

type apiWireguard struct {
	Relays    []apiRelay `json:"relays"`
	PortRange [][2]int   `json:"port_ranges"`
	SSRange   [][2]int   `json:"shadowsocks_port_ranges"`
}

type apiRelays struct {
	Locations map[string]apiLocation `json:"locations"`
	Wireguard apiWireguard           `json:"wireguard"`
}

const relayAPI = "https://api.mullvad.net/app/v1/relays"

func normalizeAPI(raw []byte) (*Snapshot, error) {
	var a apiRelays
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	if len(a.Wireguard.Relays) < 50 || len(a.Locations) == 0 {
		return nil, fmt.Errorf("unexpected relay list: %d relays, %d locations", len(a.Wireguard.Relays), len(a.Locations))
	}
	snap := &Snapshot{Source: relayAPI, Fetched: time.Now().UTC().Format(time.RFC3339),
		PortRanges: a.Wireguard.PortRange, SSPortRanges: a.Wireguard.SSRange}
	for _, x := range a.Wireguard.Relays {
		l := a.Locations[x.Location]
		var ss []string
		for _, ip := range x.SSExtra {
			if !strings.Contains(ip, ":") {
				ss = append(ss, ip)
			}
		}
		snap.Relays = append(snap.Relays, Relay{
			Hostname: x.Hostname, Active: x.Active, IPv4: x.IPv4, PublicKey: x.PubKey,
			Features: append([]string(nil), x.Features.Names...), SSIPv4: ss, QUIC: x.Features.QUIC,
			CountryCode: strings.ToUpper(x.Location[:min(2, len(x.Location))]), Country: l.Country, City: l.City,
		})
	}
	return snap, nil
}

func loadSnapshot(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	if len(snap.Relays) == 0 {
		return nil, errors.New("relay list is empty")
	}
	for i := range snap.Relays {
		r := &snap.Relays[i]
		r.Hostname = strings.ToLower(r.Hostname)
		if r.CountryCode == "" && len(r.Hostname) >= 2 {
			r.CountryCode = strings.ToUpper(r.Hostname[:2])
		}
	}
	return &snap, nil
}

func (r Relay) hasLWO() bool {
	for _, f := range r.Features {
		if f == "lwo" {
			return true
		}
	}
	return false
}

func (r Relay) hasLWO2() bool {
	for _, f := range r.Features {
		if f == "lwo_v2" {
			return true
		}
	}
	return false
}

func (r Relay) hasQUIC() bool {
	return r.QUIC != nil && len(r.QUIC.AddrIn) > 0 && r.QUIC.Token != "" && r.QUIC.Domain != ""
}

func (r Relay) methods() []string {
	var m []string
	if r.hasLWO2() {
		m = append(m, "lwo2")
	}
	if r.hasLWO() {
		m = append(m, "lwo")
	}
	if r.hasQUIC() {
		m = append(m, "quic")
	}
	if len(r.SSIPv4) > 0 {
		m = append(m, "ss")
	}
	return append(m, "tcp", "plain")
}

func (r Relay) cityCode() string {
	p := strings.Split(r.Hostname, "-")
	if len(p) >= 3 {
		return p[0] + "-" + p[1]
	}
	return r.CountryCode
}

// locationMatches: "" / "any" = everything, "se" = country, "se-sto" = country-city, "se-sto-demo-009" = server.
func locationMatches(r Relay, loc string) bool {
	loc = strings.ToLower(strings.TrimSuffix(loc, ".relays.mullvad.net"))
	if loc == "" || loc == "any" {
		return true
	}
	if r.Hostname == loc || r.IPv4 == loc {
		return true
	}
	if len(loc) == 2 {
		return r.CountryCode == strings.ToUpper(loc)
	}
	return strings.HasPrefix(r.Hostname, loc+"-")
}

// resolve returns the active relays of a location: shuffled, relays with more obfuscation
// methods first, capped at max.
func resolve(snap *Snapshot, loc string, max int) []Relay {
	var all []Relay
	for _, r := range snap.Relays {
		if r.Active && r.IPv4 != "" && locationMatches(r, loc) {
			all = append(all, r)
		}
	}
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	sort.SliceStable(all, func(i, j int) bool { return len(all[i].methods()) > len(all[j].methods()) })
	if len(all) > max {
		all = all[:max]
	}
	return all
}

type Candidate struct {
	Relay  Relay
	Method string
}

// plan expands relays into (relay, method) pairs in the order they will be tried.
func plan(relays []Relay, methods []string) []Candidate {
	var c []Candidate
	for _, r := range relays {
		have := r.methods()
		for _, m := range methods {
			for _, h := range have {
				if h == m {
					c = append(c, Candidate{Relay: r, Method: m})
					break
				}
			}
		}
	}
	return c
}

// proxyClient returns an HTTP client that goes through the bridge's mixed inbound (HTTP proxy mode).
func proxyClient(socksAddr string) (*http.Client, func()) {
	px := &url.URL{Scheme: "http", Host: socksAddr}
	tr := &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 7 * time.Second}
	return &http.Client{Transport: tr, Timeout: 8 * time.Second}, tr.CloseIdleConnections
}

func refreshSnapshot(path, socksAddr string) error {
	var last error
	for attempt := 1; attempt <= 3; attempt++ {
		if err := refreshSnapshotOnce(path, socksAddr); err == nil {
			return nil
		} else {
			last = err
		}
		if attempt < 3 {
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}
	}
	return last
}

func refreshSnapshotOnce(path, socksAddr string) error {
	cl, done := proxyClient(socksAddr)
	defer done()
	cl.Timeout = 45 * time.Second
	resp, err := cl.Get(relayAPI)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", relayAPI, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	snap, err := normalizeAPI(raw)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(snap, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, out, 0o644)
}
