package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Status is what `mvctl status` shows. Written atomically after every change.
type Status struct {
	State     string   `json:"state"` // connected | searching | error
	Location  string   `json:"location"`
	Relay     string   `json:"relay,omitempty"`
	Country   string   `json:"country,omitempty"`
	City      string   `json:"city,omitempty"`
	Method    string   `json:"method,omitempty"`
	RTTMillis int64    `json:"rtt_ms,omitempty"`
	Since     string   `json:"since"`
	ExitIP    string   `json:"exit_ip,omitempty"`
	LastRound []string `json:"last_round,omitempty"`
	LastError string   `json:"last_error,omitempty"`
	Pid       int      `json:"pid"`
}

// App carries the directories shared by all subcommands.
type App struct {
	dir, runDir string
	proxy       string // HTTP proxy for the account API (optional)
	apiBase     string // overrides https://api.mullvad.net (tests only)
}

func (a *App) paths() (settings, snapshot, status, config, pid, singbox string) {
	return a.dir + "/settings.conf", a.dir + "/relays-snapshot.json", a.runDir + "/status.json",
		a.runDir + "/config.json", a.runDir + "/pid", a.dir + "/sing-box"
}

func (a *App) loadAll() (Settings, *Snapshot, error) {
	settingsPath, snapshotPath, _, _, _, _ := a.paths()
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return Settings{}, nil, fmt.Errorf("read %s: %w", settingsPath, err)
	}
	set, err := parseSettings(string(raw))
	if err != nil {
		return Settings{}, nil, err
	}
	snap, err := loadSnapshot(snapshotPath)
	if err != nil {
		return set, nil, err
	}
	return set, snap, nil
}

func (a *App) status() {
	_, _, statusPath, _, _, _ := a.paths()
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		fmt.Printf("not running: no status file (%v)\n", err)
		os.Exit(1)
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		fmt.Printf("corrupt status file: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(st.describe())
}

func (a *App) check() {
	a.status()
	set, _, err := a.loadAll()
	if err != nil {
		return
	}
	ok, detail, ip := probe(set)
	switch {
	case !ok:
		fmt.Println("check: FAILED — " + detail)
		os.Exit(1)
	case ip != "":
		fmt.Printf("check: OK — %s (exit IP %s)\n", detail, ip)
	default:
		fmt.Println("check: OK — " + detail)
	}
}

func (a *App) setLocation(loc string) {
	settingsPath, _, _, _, pidPath, _ := a.paths()
	loc = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(loc), ".relays.mullvad.net"))
	_, snap, err := a.loadAll()
	if err != nil {
		fatalf("%v", err)
	}
	matches := resolve(snap, loc, 1<<30)
	if len(matches) == 0 {
		fatalf("no relay matches %q — see `mvctl locations`", loc)
	}
	if err := setLocation(settingsPath, loc); err != nil {
		fatalf("write %s: %v", settingsPath, err)
	}
	fmt.Printf("location set to %s: %d relay(s)\n", loc, len(matches))
	for _, r := range matches[:min(3, len(matches))] {
		fmt.Printf("  %s  %s / %s  %s\n", r.Hostname, r.Country, r.City, strings.Join(r.methods(), ","))
	}
	if len(matches) > 3 {
		fmt.Printf("  … %d more\n", len(matches)-3)
	}
	if b, err := os.ReadFile(pidPath); err == nil {
		var pid int
		fmt.Sscanf(string(b), "%d", &pid)
		if pid > 0 && syscall.Kill(pid, syscall.SIGHUP) == nil {
			fmt.Println("supervisor told to reconnect")
		}
	}
}

func (a *App) listLocations(cc string) {
	_, snap, err := a.loadAll()
	if err != nil {
		fatalf("%v", err)
	}
	if cc != "" {
		a.listCities(snap, strings.ToLower(cc))
		return
	}
	type agg struct {
		name                            string
		lwo2, lwo, quic, ss, tcp, plain int
	}
	m := map[string]*agg{}
	for _, r := range snap.Relays {
		if !r.Active || r.IPv4 == "" {
			continue
		}
		x := m[r.CountryCode]
		if x == nil {
			x = &agg{name: r.Country}
			m[r.CountryCode] = x
		}
		if r.hasLWO2() {
			x.lwo2++
		}
		if r.hasLWO() {
			x.lwo++
		}
		if r.hasQUIC() {
			x.quic++
		}
		if r.hasSS() {
			x.ss++
		}
		x.tcp++
		x.plain++
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]].plain != m[keys[j]].plain {
			return m[keys[i]].plain < m[keys[j]].plain // relay-rich countries first
		}
		return keys[i] < keys[j]
	})
	fmt.Println("cc  country           relays  lwo2 / lwo / quic / ss / tcp / plain")
	for _, k := range keys {
		x := m[k]
		fmt.Printf("%-4s%-18s%-9d%d / %d / %d / %d / %d / %d\n", k, x.name, x.plain, x.lwo2, x.lwo, x.quic, x.ss, x.tcp, x.plain)
	}
}

func (a *App) listCities(snap *Snapshot, cc string) {
	type agg struct {
		name string
		n    int
	}
	m := map[string]*agg{}
	for _, r := range snap.Relays {
		if !r.Active || !strings.EqualFold(r.CountryCode, cc) {
			continue
		}
		x := m[r.cityCode()]
		if x == nil {
			x = &agg{name: r.City}
			m[r.cityCode()] = x
		}
		x.n++
	}
	if len(m) == 0 {
		fatalf("no relays in country %q", cc)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("city code     city            relays")
	for _, k := range keys {
		fmt.Printf("%-14s%-16s%d\n", k, m[k].name, m[k].n)
	}
}

func (a *App) listRelays(loc string) {
	_, snap, err := a.loadAll()
	if err != nil {
		fatalf("%v", err)
	}
	rs := resolve(snap, loc, 1<<30)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Hostname < rs[j].Hostname })
	if len(rs) == 0 {
		fatalf("no relay matches %q", loc)
	}
	fmt.Printf("%d relay(s) for %q\n  hostname             country / city                 entry IPv4        methods\n", len(rs), loc)
	for _, r := range rs {
		fmt.Printf("  %-21s%-32s%-18s%s\n", r.Hostname, r.Country+" / "+r.City, r.IPv4, strings.Join(r.methods(), ","))
	}
}

func (a *App) showPlan() {
	set, snap, err := a.loadAll()
	if err != nil {
		fatalf("%v", err)
	}
	c := plan(resolve(snap, set.Location, set.MaxRelays), set.Methods)
	fmt.Printf("location %q, methods %s, up to %d relays -> %d candidate(s) in try order:\n",
		set.Location, strings.Join(set.Methods, ","), set.MaxRelays, len(c))
	for i, x := range c {
		fmt.Printf("  %2d. %-21s %-5s %-15s %s / %s\n", i+1, x.Relay.Hostname, x.Method, x.Endpoint, x.Relay.Country, x.Relay.City)
	}
}

func (st Status) describe() string {
	since := st.Since
	if t, err := time.Parse(time.RFC3339, st.Since); err == nil {
		since = t.Local().Format("2006-01-02 15:04:05") + " (" + time.Since(t).Round(time.Second).String() + " ago)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "state   : %s\n", st.State)
	fmt.Fprintf(&b, "location: %s\n", st.Location)
	if st.Relay != "" {
		fmt.Fprintf(&b, "relay   : %s (%s / %s) via %s\n", st.Relay, st.Country, st.City, st.Method)
	}
	if st.ExitIP != "" {
		fmt.Fprintf(&b, "exit IP : %s\n", st.ExitIP)
	}
	if st.RTTMillis > 0 {
		fmt.Fprintf(&b, "RTT     : %d ms\n", st.RTTMillis)
	}
	fmt.Fprintf(&b, "since   : %s\n", since)
	if st.LastError != "" {
		fmt.Fprintf(&b, "error   : %s\n", st.LastError)
	}
	for _, l := range st.LastRound {
		fmt.Fprintf(&b, "  tried : %s\n", l)
	}
	return b.String()
}
