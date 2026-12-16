package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testSnapshot() *Snapshot {
	return &Snapshot{Relays: []Relay{
		{Hostname: "se-sto-demo-001", Active: true, IPv4: "198.51.100.1", PublicKey: "k1", Features: []string{"lwo", "quic"}, SSIPv4: []string{"198.51.100.2"}, CountryCode: "SE", Country: "Sweden", City: "Stockholm"},
		{Hostname: "se-sto-demo-002", Active: true, IPv4: "198.51.100.3", PublicKey: "k2", Features: nil, SSIPv4: []string{"198.51.100.4"}, CountryCode: "SE", Country: "Sweden", City: "Stockholm"},
		{Hostname: "se-got-demo-001", Active: true, IPv4: "198.51.100.5", PublicKey: "k3", Features: []string{"quic"}, SSIPv4: nil, CountryCode: "SE", Country: "Sweden", City: "Gothenburg"},
		{Hostname: "de-ber-demo-001", Active: true, IPv4: "198.51.100.8", PublicKey: "k4", Features: []string{"lwo"}, SSIPv4: []string{"198.51.100.9"}, CountryCode: "DE", Country: "Germany", City: "Berlin"},
		{Hostname: "se-sto-demo-003", Active: false, IPv4: "198.51.100.6", PublicKey: "k5", Features: []string{"lwo"}, SSIPv4: []string{"198.51.100.7"}, CountryCode: "SE", Country: "Sweden", City: "Stockholm"},
	}}
}

func TestLocationMatches(t *testing.T) {
	r := Relay{Hostname: "se-sto-demo-009", IPv4: "198.51.100.23", CountryCode: "SE"}
	for loc, want := range map[string]bool{
		"": true, "any": true, "SE": true, "se": true, "se-sto": true, "SE-STO": true,
		"se-sto-demo-009": true, "se-sto-demo-009.relays.mullvad.net": true, "198.51.100.23": true,
		"de": false, "se-got": false, "se-sto-demo-001": false, "fi": false,
	} {
		if got := locationMatches(r, loc); got != want {
			t.Fatalf("locationMatches(%q) = %v, want %v", loc, got, want)
		}
	}
}

func TestResolveAndPlan(t *testing.T) {
	snap := testSnapshot()
	names := func(rs []Relay) string {
		var s []string
		for _, r := range rs {
			s = append(s, r.Hostname)
		}
		return strings.Join(s, ",")
	}
	if got := names(resolve(snap, "se", 10)); strings.Count(got, ",") != 2 || strings.Contains(got, "de-") || strings.Contains(got, "wg-003") {
		t.Fatalf("resolve(se) = %q", got)
	}
	if got := names(resolve(snap, "se-sto", 10)); strings.Count(got, ",") != 1 || strings.Contains(got, "got") {
		t.Fatalf("resolve(se-sto) = %q", got)
	}
	if got := names(resolve(snap, "se-sto-demo-002", 10)); got != "se-sto-demo-002" {
		t.Fatalf("resolve(hostname) = %q", got)
	}
	if got := len(resolve(snap, "se", 2)); got != 2 {
		t.Fatalf("cap ignored: %d", got)
	}
	// Relays with more methods come first, whatever the shuffle does.
	if first := resolve(snap, "se", 10)[0].Hostname; first != "se-sto-demo-001" {
		t.Fatalf("first = %s, want se-sto-demo-001", first)
	}

	var pairs []string
	for _, c := range plan(resolve(snap, "se", 10), []string{"lwo", "ss"}) {
		pairs = append(pairs, c.Relay.Hostname[len("se-"):]+"/"+c.Method)
	}
	if len(pairs) != 3 || strings.Contains(strings.Join(pairs, " "), "got") || pairs[0] != "sto-demo-001/lwo" || pairs[1] != "sto-demo-001/ss" {
		t.Fatalf("plan(lwo,ss) = %v", pairs)
	}
	pairs = nil
	for _, c := range plan(resolve(snap, "se", 10), []string{"lwo", "ss", "plain"}) {
		pairs = append(pairs, c.Relay.Hostname[len("se-"):]+"/"+c.Method)
	}
	// 001: lwo, ss, plain; 002: ss, plain; got: plain -> 6
	if len(pairs) != 6 {
		t.Fatalf("plan(lwo,ss,plain) = %v", pairs)
	}
}

func TestSettings(t *testing.T) {
	s, err := parseSettings("# comment\nWG_ADDRESS=198.51.100.12\nWG_PRIVATE_KEY=\"abc\"\nLOCATION=SE\nMETHODS=ss, lwo\nMAX_RELAYS=3\nCONNECT_TIMEOUT=7\n")
	if err != nil {
		t.Fatal(err)
	}
	if s.WGAddress != "198.51.100.12" || s.WGPrivateKey != "abc" || s.Location != "se" || s.wgCIDR() != "198.51.100.12/32" {
		t.Fatalf("parsed %+v", s)
	}
	if strings.Join(s.Methods, ",") != "ss,lwo" || s.MaxRelays != 3 || s.ConnectTimeout != 7*time.Second {
		t.Fatalf("parsed %+v", s)
	}
	d := defaultSettings()
	if strings.Join(d.Methods, ",") != "lwo2,lwo,quic,ss,tcp,plain" || d.LWOPort != 53 || d.LWOListenPort != 51820 || d.SSPort != 443 || d.QUICPort != 443 || d.TCPPort != 5001 || d.PlainPort != 51820 || d.FailThreshold != 3 || d.ReselectInterval != 6*time.Hour || len(d.HealthURLs) != 2 {
		t.Fatalf("defaults %+v", d)
	}
	if _, err := parseSettings("WG_ADDRESS=198.51.100.10\n"); err == nil || !strings.Contains(err.Error(), "WG_PRIVATE_KEY") {
		t.Fatalf("missing private key not reported: %v", err)
	}
	if _, err := parseSettings("WG_ADDRESS=198.51.100.10\nWG_PRIVATE_KEY=k\nMETHODS=udp-tcp\n"); err == nil {
		t.Fatal("unknown method accepted")
	}
	if _, err := parseSettings("WG_ADDRESS=198.51.100.10\nWG_PRIVATE_KEY=k\nSS_PORT=abc\n"); err == nil {
		t.Fatal("bad port accepted")
	}
	parsed, err := parseSettings("WG_ADDRESS=198.51.100.10\nWG_PRIVATE_KEY=k\nMTU=1380\n")
	if err != nil || parsed.MTU != 1380 {
		t.Fatalf("MTU override: %+v, %v", parsed.MTU, err)
	}
	if _, err := parseSettings("WG_ADDRESS=198.51.100.10\nWG_PRIVATE_KEY=k\nMTU=100\n"); err == nil {
		t.Fatal("invalid MTU accepted")
	}
}

func TestBuildConfig(t *testing.T) {
	s := defaultSettings()
	s.WGAddress, s.WGPrivateKey = "198.51.100.14", "PRIV"
	for _, c := range []Candidate{
		{Relay: Relay{Hostname: "a", IPv4: "198.51.100.16", PublicKey: "KA", Features: []string{"lwo"}}, Method: "lwo"},
		{Relay: Relay{Hostname: "a2", IPv4: "198.51.100.16", PublicKey: "KA", Features: []string{"lwo_v2"}}, Method: "lwo2"},
		{Relay: Relay{Hostname: "b", IPv4: "198.51.100.17", PublicKey: "KB", SSIPv4: []string{"198.51.100.18"}}, Method: "ss", Endpoint: "198.51.100.18"},
		{Relay: Relay{Hostname: "c", IPv4: "198.51.100.19", PublicKey: "KC"}, Method: "plain"},
		{Relay: Relay{Hostname: "d", IPv4: "198.51.100.20", PublicKey: "KD", QUIC: &QuicFeature{AddrIn: []string{"198.51.100.21"}, Token: "token", Domain: "d.example.invalid"}}, Method: "quic"},
		{Relay: Relay{Hostname: "e", IPv4: "198.51.100.22", PublicKey: "KE"}, Method: "tcp"},
	} {
		cfg, err := buildConfig(s, c)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(cfg)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		ep := m["endpoints"].([]any)[0].(map[string]any)
		peer := ep["peers"].([]any)[0].(map[string]any)
		if ep["private_key"] != "PRIV" || ep["address"].([]any)[0] != "198.51.100.14/32" || peer["public_key"] == nil {
			t.Fatalf("%s: %s", c.Method, b)
		}
		switch c.Method {
		case "lwo", "lwo2":
			if peer["address"] != "127.0.0.1" || peer["port"] != float64(51820) || ep["detour"] != nil || len(m["outbounds"].([]any)) != 1 {
				t.Fatalf("%s: %s", c.Method, b)
			}
		case "ss":
			ss := m["outbounds"].([]any)[0].(map[string]any)
			if ep["detour"] != ssTag || ss["server"] != "198.51.100.18" || ss["server_port"] != float64(443) || ss["password"] != ssPassword || peer["address"] != "127.0.0.1" {
				t.Fatalf("ss: %s", b)
			}
		case "plain":
			if peer["address"] != "198.51.100.19" || peer["port"] != float64(51820) || ep["detour"] != nil {
				t.Fatalf("plain: %s", b)
			}
		case "quic", "tcp":
			if peer["address"] != "127.0.0.1" || peer["port"] != float64(51820) || ep["detour"] != nil || ep["mtu"] != float64(1280) {
				t.Fatalf("%s: %s", c.Method, b)
			}
		}
		dns := m["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
		if dns["server"] != "10.64.0.1" || dns["detour"] != tunnelTag {
			t.Fatalf("dns: %s", b)
		}
		in := m["inbounds"].([]any)[0].(map[string]any)
		if in["listen_port"] != float64(1081) || in["listen"] != "127.0.0.1" {
			t.Fatalf("inbound: %s", b)
		}
	}
	if _, err := buildConfig(s, Candidate{Relay: Relay{Hostname: "x", IPv4: "198.51.100.1"}, Method: "ss"}); err == nil {
		t.Fatal("ss without address accepted")
	}
	if _, err := buildConfig(s, Candidate{Relay: Relay{Hostname: "x", IPv4: "198.51.100.1"}, Method: "quic"}); err == nil {
		t.Fatal("quic without metadata accepted")
	}
	s.MTU = 1400
	cfg, err := buildConfig(s, Candidate{Relay: Relay{Hostname: "plain", IPv4: "192.0.2.1", PublicKey: "key"}, Method: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg["endpoints"].([]any)[0].(map[string]any)["mtu"] != 1400 {
		t.Fatalf("MTU override not applied: %+v", cfg)
	}
}

func TestSetLocationRewrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "settings.conf")
	orig := "# Mullvad router key\nWG_ADDRESS=198.51.100.12\nWG_PRIVATE_KEY=abc\nLOCATION=se\nMETHODS=lwo,ss\n"
	if err := os.WriteFile(p, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setLocation(p, "de-ber"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	want := strings.Replace(orig, "LOCATION=se", "LOCATION=de-ber", 1)
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if err := setLocation(p, "nl"); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(p)
	if strings.Count(string(got), "LOCATION=") != 1 || !strings.Contains(string(got), "LOCATION=nl") {
		t.Fatalf("second set:\n%s", got)
	}
	if err := setLocation(p, "se-sto"); strings.Contains(string(got), "# Mullvad router key\n") == false && err != nil {
		t.Fatal(err)
	}
}

func TestLwoRoundTripAndKeys(t *testing.T) {
	key := bytes.Repeat([]byte{0xef}, 32)
	pkt := make([]byte, 132)
	pkt[0] = lwoData
	orig := append([]byte(nil), pkt...)
	lwoObfuscate(pkt, key, 0x5a)
	if bytes.Equal(pkt, orig) || !bytes.Equal(pkt[32:], orig[32:]) || pkt[1] != 0x5a|0x80 {
		t.Fatal("obfuscate")
	}
	lwoDeobfuscate(pkt, key)
	if !bytes.Equal(pkt, orig) {
		t.Fatal("round trip")
	}
	for typ, n := range map[byte]int{lwoInitiation: 148, lwoResponse: 92, lwoCookie: 64, lwoData: 32} {
		if lwoHeaderLen(typ) != n {
			t.Fatalf("header len %d", typ)
		}
	}
	if _, _, err := wgPublicKey(base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := wgPublicKey("not a key"); err == nil {
		t.Fatal("bad private key accepted")
	}
}

func TestParseExitIP(t *testing.T) {
	if got := parseExitIP([]byte(`{"ipv4":"198.51.100.24","mullvad_exit_ip":true}`)); got != "198.51.100.24" {
		t.Fatalf("exit ip %q", got)
	}
	if got := parseExitIP([]byte(`{"ipv4":"198.51.100.24","mullvad_exit_ip":false}`)); got != "" {
		t.Fatalf("must be empty when not on Mullvad, got %q", got)
	}
}

func TestAPIFeatures(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{`["lwo","quic"]`, "lwo,quic"},
		{`{"quic":{"addr_in":["192.0.2.1"]},"lwo":{},"daita":{}}`, "daita,lwo,quic"},
		{`null`, ""},
	}
	for _, test := range tests {
		var features apiFeatures
		if err := json.Unmarshal([]byte(test.raw), &features); err != nil {
			t.Fatalf("Unmarshal(%s): %v", test.raw, err)
		}
		if got := strings.Join(features.Names, ","); got != test.want {
			t.Fatalf("Unmarshal(%s) = %q, want %q", test.raw, got, test.want)
		}
	}
	var features apiFeatures
	raw := `{"quic":{"addr_in":["192.0.2.1"],"token":"public-token","domain":"de-ber-demo-001.example.invalid"}}`
	if err := json.Unmarshal([]byte(raw), &features); err != nil {
		t.Fatal(err)
	}
	if features.QUIC == nil || features.QUIC.Token != "public-token" || features.QUIC.Domain != "de-ber-demo-001.example.invalid" || len(features.QUIC.AddrIn) != 1 {
		t.Fatalf("QUIC metadata = %+v", features.QUIC)
	}
	for _, raw := range []string{`42`, `[1]`} {
		var features apiFeatures
		if err := json.Unmarshal([]byte(raw), &features); err == nil {
			t.Fatalf("Unmarshal(%s) accepted invalid features", raw)
		}
	}
}

func TestNormalizeAPIFeatureFormats(t *testing.T) {
	relays := make([]map[string]any, 50)
	for i := range relays {
		features := any(map[string]any{"lwo": map[string]any{}, "daita": map[string]any{}, "lwo_v2": map[string]any{}, "quic": map[string]any{"addr_in": []string{"192.0.2.2"}, "token": "token", "domain": "de-ber-demo-001.example.invalid"}})
		if i == 1 {
			features = []string{"lwo", "quic"}
		} else if i == 2 {
			features = nil
		}
		relays[i] = map[string]any{
			"hostname": "de-ber-demo-001", "active": true, "ipv4_addr_in": "192.0.2.1",
			"public_key": "key", "features": features, "location": "de-ber",
		}
	}
	raw, err := json.Marshal(map[string]any{
		"locations": map[string]any{"de-ber": map[string]any{"country": "Germany", "city": "Berlin"}},
		"wireguard": map[string]any{"relays": relays},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := normalizeAPI(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Relays) != 50 {
		t.Fatalf("normalized %d relays", len(snap.Relays))
	}
	if got := strings.Join(snap.Relays[0].Features, ","); got != "daita,lwo,lwo_v2,quic" {
		t.Fatalf("object features = %q", got)
	}
	if !snap.Relays[0].hasLWO2() {
		t.Fatal("LWO v2 feature was not normalized")
	}
	if !snap.Relays[0].hasQUIC() || snap.Relays[0].QUIC.Token != "token" {
		t.Fatalf("normalized QUIC = %+v", snap.Relays[0].QUIC)
	}
	if got := strings.Join(snap.Relays[1].Features, ","); got != "lwo,quic" {
		t.Fatalf("array features = %q", got)
	}
	if len(snap.Relays[2].Features) != 0 {
		t.Fatalf("null features = %v", snap.Relays[2].Features)
	}
}

func TestRankCandidates(t *testing.T) {
	candidates := []Candidate{
		{Relay: Relay{Hostname: "de-ber-demo-001"}, Method: "lwo"},
		{Relay: Relay{Hostname: "de-ber-demo-002"}, Method: "ss"},
		{Relay: Relay{Hostname: "de-ber-demo-003"}, Method: "plain"},
	}
	failures := map[string]int{"de-ber-demo-001/lwo": 2, "de-ber-demo-002/ss": 1}
	rankCandidates(candidates, failures)
	got := []string{candidateKey(candidates[0]), candidateKey(candidates[1]), candidateKey(candidates[2])}
	want := []string{"de-ber-demo-003/plain", "de-ber-demo-002/ss", "de-ber-demo-001/lwo"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rank = %v, want %v", got, want)
		}
	}
	s := &Supervisor{}
	s.recordFailureForReason(candidates[0], "settings changed")
	if len(s.failures) != 0 {
		t.Fatalf("settings change recorded as network failure: %v", s.failures)
	}
	s.recordFailureForReason(candidates[0], "periodic reselection")
	if len(s.failures) != 0 {
		t.Fatalf("periodic reselection recorded as network failure: %v", s.failures)
	}
	s.recordFailureForReason(candidates[0], "checks failed")
	if s.failures[candidateKey(candidates[0])] != 1 {
		t.Fatalf("network failure not recorded: %v", s.failures)
	}
}

func TestRankCandidatesWithLatency(t *testing.T) {
	lwo := Candidate{Relay: Relay{Hostname: "de-ber-demo-001"}, Method: "lwo"}
	quic := Candidate{Relay: Relay{Hostname: "de-ber-demo-001"}, Method: "quic"}
	unknown := Candidate{Relay: Relay{Hostname: "de-ber-demo-002"}, Method: "ss"}
	candidates := []Candidate{lwo, quic, unknown}
	rtts := map[string]time.Duration{
		candidateKey(lwo):  100 * time.Millisecond,
		candidateKey(quic): 10 * time.Millisecond,
	}
	rankCandidatesWithLatency(candidates, nil, rtts, false)
	if candidateKey(candidates[0]) != candidateKey(quic) {
		t.Fatalf("lower scored QUIC not preferred: %v", candidates)
	}
	rtts[candidateKey(lwo)] = 50 * time.Millisecond
	rankCandidatesWithLatency(candidates, nil, rtts, false)
	if candidateKey(candidates[0]) != candidateKey(lwo) {
		t.Fatalf("lower scored LWO not preferred: %v", candidates)
	}
	rankCandidatesWithLatency(candidates, nil, rtts, true)
	if candidateKey(candidates[0]) != candidateKey(unknown) {
		t.Fatalf("unmeasured candidate not preferred during exploration: %v", candidates)
	}
}

func TestRecordLatency(t *testing.T) {
	s := &Supervisor{}
	c := Candidate{Relay: Relay{Hostname: "de-ber-demo-001"}, Method: "lwo"}
	s.recordLatency(c, 100*time.Millisecond)
	s.recordLatency(c, 50*time.Millisecond)
	if got := s.rtts[candidateKey(c)]; got != 87*time.Millisecond+500*time.Microsecond {
		t.Fatalf("EWMA = %s", got)
	}
	if s.lastRTT != 50*time.Millisecond {
		t.Fatalf("last RTT = %s", s.lastRTT)
	}
}

func TestHealthClientReuse(t *testing.T) {
	var client HealthClient
	s := defaultSettings()
	first := client.get(s)
	if first != client.get(s) {
		t.Fatal("health client was not reused")
	}
	client.Close()
	if client.client != nil || client.transport != nil || client.addr != "" {
		t.Fatal("health client was not reset")
	}
	second := client.get(s)
	if first == second {
		t.Fatal("closed health client was reused")
	}
	s.SocksAddr = "127.0.0.1:1082"
	if third := client.get(s); third == second {
		t.Fatal("health client was not recreated after address change")
	}
	client.Close()
}

func TestWriteFileAtomicPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.conf")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "new" {
		t.Fatalf("content %q, err %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, err %v", info.Mode(), err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file remains: %v", err)
	}
}
