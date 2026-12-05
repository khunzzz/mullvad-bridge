package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// probe answers "does the tunnel carry traffic and DNS right now?" with HTTP requests sent
// through the bridge's mixed inbound (used as an HTTP proxy). An answer from Mullvad's
// connectivity check, or from the tunnel gateway, means the WireGuard handshake succeeded.
func probe(s Settings) (ok bool, detail, exitIP string) {
	cl, done := proxyClient(s.SocksAddr)
	defer done()
	var last string
	for _, u := range s.HealthURLs {
		resp, err := cl.Get(u)
		if err != nil {
			last = shorten(err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		if u == defaultHealthGateway {
			return true, fmt.Sprintf("%s answered HTTP %d", u, resp.StatusCode), ""
		}
		if resp.StatusCode == http.StatusOK {
			txt := shorten(strings.TrimSpace(string(body)))
			return true, fmt.Sprintf("%s: %s", u, txt), parseExitIP(body)
		}
		last = fmt.Sprintf("%s: HTTP %d", u, resp.StatusCode)
	}
	if last == "" {
		last = "no response through the tunnel"
	}
	return false, last, ""
}

// parseExitIP reads am.i.mullvad.net/json and returns the exit address only when Mullvad
// confirms the request arrived through its network.
func parseExitIP(body []byte) string {
	var j struct {
		IPv4        string `json:"ipv4"`
		MullvadExit bool   `json:"mullvad_exit_ip"`
	}
	if json.Unmarshal(body, &j) == nil && j.MullvadExit && j.IPv4 != "" {
		return j.IPv4
	}
	return ""
}

func exitIP(s Settings) string {
	cl, done := proxyClient(s.SocksAddr)
	defer done()
	resp, err := cl.Get("https://am.i.mullvad.net/json")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ""
	}
	return parseExitIP(body)
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}
