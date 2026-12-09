package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Settings is settings.conf: shell-style KEY=VALUE so it can be edited with vi on the router.
type Settings struct {
	WGAddress        string
	WGPrivateKey     string
	Location         string
	Methods          []string
	MTU              int
	MaxRelays        int
	SocksAddr        string
	LWOPort          int
	LWOListenPort    int
	SSPort           int
	QUICPort         int
	TCPPort          int
	PlainPort        int
	ConnectTimeout   time.Duration
	CheckInterval    time.Duration
	FailThreshold    int
	ReselectInterval time.Duration
	HealthURLs       []string
}

const defaultHealthConnected = "https://am.i.mullvad.net/connected"
const defaultHealthGateway = "http://10.64.0.1/"

func defaultSettings() Settings {
	return Settings{
		Methods:          []string{"lwo2", "lwo", "quic", "ss", "tcp", "plain"},
		MaxRelays:        8,
		SocksAddr:        "127.0.0.1:1081",
		LWOPort:          53,
		LWOListenPort:    51820,
		SSPort:           443,
		QUICPort:         443,
		TCPPort:          5001,
		PlainPort:        51820,
		ConnectTimeout:   15 * time.Second,
		CheckInterval:    30 * time.Second,
		FailThreshold:    3,
		ReselectInterval: 6 * time.Hour,
		HealthURLs:       []string{defaultHealthConnected, defaultHealthGateway},
	}
}

func parseSettings(raw string) (Settings, error) {
	s := defaultSettings()
	kv := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '='); i > 0 {
			kv[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	var err error
	get := func(k string) (string, bool) { v, ok := kv[k]; return strings.Trim(v, `"'`), ok }
	if v, ok := get("WG_ADDRESS"); ok {
		s.WGAddress = v
	}
	if v, ok := get("WG_PRIVATE_KEY"); ok {
		s.WGPrivateKey = v
	}
	if v, ok := get("LOCATION"); ok {
		s.Location = strings.ToLower(v)
	}
	if v, ok := get("METHODS"); ok {
		var methods []string
		for _, m := range strings.Split(v, ",") {
			m = strings.ToLower(strings.TrimSpace(m))
			switch m {
			case "lwo2", "lwo", "quic", "ss", "tcp", "plain":
				methods = append(methods, m)
			case "":
			default:
				return s, fmt.Errorf("METHODS: unknown method %q (lwo2, lwo, quic, ss, tcp, plain)", m)
			}
		}
		if len(methods) > 0 {
			s.Methods = methods
		}
	}
	if v, ok := get("MTU"); ok {
		if s.MTU, err = strconv.Atoi(v); err != nil || s.MTU < 0 || s.MTU > 1500 || (s.MTU > 0 && s.MTU < 576) {
			return s, fmt.Errorf("MTU: %q must be 0 or between 576 and 1500", v)
		}
	}
	if v, ok := get("MAX_RELAYS"); ok {
		if s.MaxRelays, err = strconv.Atoi(v); err != nil || s.MaxRelays < 1 {
			return s, fmt.Errorf("MAX_RELAYS: %q is not a positive number", v)
		}
	}
	if v, ok := get("SOCKS_ADDR"); ok && v != "" {
		s.SocksAddr = v
	}
	for k, dst := range map[string]*int{"LWO_PORT": &s.LWOPort, "SS_PORT": &s.SSPort, "QUIC_PORT": &s.QUICPort, "TCP_PORT": &s.TCPPort, "PLAIN_PORT": &s.PlainPort, "LWO_LISTEN_PORT": &s.LWOListenPort} {
		if v, ok := get(k); ok {
			if *dst, err = strconv.Atoi(v); err != nil || *dst < 1 || *dst > 65535 {
				return s, fmt.Errorf("%s: %q is not a port", k, v)
			}
		}
	}
	for k, dst := range map[string]*time.Duration{"CONNECT_TIMEOUT": &s.ConnectTimeout, "CHECK_INTERVAL": &s.CheckInterval} {
		if v, ok := get(k); ok {
			n, e := strconv.Atoi(v)
			if e != nil || n < 1 {
				return s, fmt.Errorf("%s: %q is not a number of seconds", k, v)
			}
			*dst = time.Duration(n) * time.Second
		}
	}
	if v, ok := get("FAIL_THRESHOLD"); ok {
		if s.FailThreshold, err = strconv.Atoi(v); err != nil || s.FailThreshold < 1 {
			return s, fmt.Errorf("FAIL_THRESHOLD: %q is not a positive number", v)
		}
	}
	if v, ok := get("RESELECT_INTERVAL"); ok {
		seconds, e := strconv.Atoi(v)
		if e != nil || seconds < 0 {
			return s, fmt.Errorf("RESELECT_INTERVAL: %q is not a number of seconds", v)
		}
		s.ReselectInterval = time.Duration(seconds) * time.Second
	}
	if v, ok := get("HEALTH_URLS"); ok && v != "" {
		var urls []string
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				urls = append(urls, u)
			}
		}
		s.HealthURLs = urls
	}
	if strings.TrimSpace(s.WGAddress) == "" {
		return s, errors.New("WG_ADDRESS is not set (Address from the Mullvad WireGuard config)")
	}
	if strings.TrimSpace(s.WGPrivateKey) == "" {
		return s, errors.New("WG_PRIVATE_KEY is not set (PrivateKey from the Mullvad WireGuard config)")
	}
	return s, nil
}

func (s Settings) wgCIDR() string {
	if strings.Contains(s.WGAddress, "/") {
		return s.WGAddress
	}
	return s.WGAddress + "/32"
}

// setLocation rewrites only the LOCATION line and keeps every other line of the file.
func setLocation(path, location string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	done := false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if ok && strings.TrimSpace(k) == "LOCATION" {
			lines[i] = "LOCATION=" + location
			done = true
			break
		}
	}
	if !done {
		for i, l := range lines {
			if strings.TrimSpace(l) == "" && i >= len(lines)-2 {
				lines[i] = "LOCATION=" + location
				done = true
				break
			}
		}
	}
	if !done {
		lines = append(lines, "LOCATION="+location)
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return writeFileAtomic(path, []byte(out), 0o600)
}
