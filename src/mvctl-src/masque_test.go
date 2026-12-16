package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEndpointFailover(t *testing.T) {
	r := Relay{Hostname: "xx-demo-001", IPv4: "192.0.2.1",
		QUIC:   &QuicFeature{AddrIn: []string{"::1", "192.0.2.2", "bad", "192.0.2.2", "192.0.2.3"}, Domain: "demo.invalid", Token: "fixture-only"},
		SSIPv4: []string{"", "192.0.2.4", "192.0.2.4", "192.0.2.5"}}
	cs := plan([]Relay{r}, []string{"quic", "ss", "plain"})
	if len(cs) != 5 {
		t.Fatalf("got %d candidates, want two QUIC, two SS and one plain", len(cs))
	}
	for i, want := range []string{"quic/192.0.2.2", "quic/192.0.2.3", "ss/192.0.2.4", "ss/192.0.2.5", "plain"} {
		if key := candidateKey(cs[i]); key != r.Hostname+"/"+want {
			t.Fatalf("candidate %d: %s", i, key)
		}
	}
	cfg, err := buildConfig(defaultSettings(), cs[3])
	if err != nil {
		t.Fatal(err)
	}
	if cfg["outbounds"].([]any)[0].(map[string]any)["server"] != "192.0.2.5" {
		t.Fatal("second SS address was ignored")
	}
	s := &Supervisor{}
	s.recordFailure(cs[0])
	rankCandidates(cs, s.failures)
	if candidateKey(cs[0]) != r.Hostname+"/quic/192.0.2.3" {
		t.Fatal("failure penalized sibling endpoint")
	}
	r.QUIC.AddrIn = []string{"::1", "bad"}
	r.SSIPv4 = []string{"invalid"}
	if r.hasQUIC() || len(plan([]Relay{r}, []string{"ss", "quic"})) != 0 {
		t.Fatal("unusable addresses should not be advertised")
	}
}

func TestMasqueProcessContract(t *testing.T) {
	dir := t.TempDir()
	// Stop at config validation. Only the test helper may run, not sing-box.
	s := &Supervisor{set: defaultSettings(), masquePath: filepath.Join(dir, "forwarder"),
		configPath: filepath.Join(dir, "config.json"), singboxPath: filepath.Join(dir, "missing")}
	defer s.stopAll()
	s.set.ConnectTimeout = 7 * time.Second
	t.Setenv("RESULT", filepath.Join(dir, "result"))
	script := `#!/bin/sh
printf '%s\n' "$@" > "$RESULT"
printf 'stdin=' >> "$RESULT"
cat >> "$RESULT"
`
	if err := os.WriteFile(s.masquePath, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	r := Relay{Hostname: "xx-demo-001", IPv4: "192.0.2.1", QUIC: &QuicFeature{AddrIn: []string{"192.0.2.3", "192.0.2.2"}, Domain: "demo.invalid", Token: "fixture-only"}}
	candidates := plan([]Relay{r}, []string{"quic"})
	if len(candidates) != 2 {
		t.Fatal("missing second QUIC endpoint")
	}
	s.try(candidates[1])
	if s.masque == nil {
		t.Fatal("forwarder was not started")
	}
	select {
	case <-s.masque.done:
	case <-time.After(3 * time.Second):
		t.Fatal("forwarder did not receive EOF")
	}
	data, err := os.ReadFile(os.Getenv("RESULT"))
	if err != nil {
		t.Fatal(err)
	}
	args, input, ok := strings.Cut(string(data), "stdin=")
	if !ok || strings.Contains(args, "fixture-only") || input != "Bearer fixture-only\n" ||
		!strings.Contains(args, "--auth-stdin\n") || !strings.Contains(args, "--connect-timeout\n7\n") ||
		!strings.Contains(args, "--server-addr\n192.0.2.2:443\n") {
		t.Fatal("expected header only on stdin, configured deadline and selected endpoint on argv")
	}
}
