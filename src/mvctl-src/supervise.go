package main

import (
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Supervisor is the connection manager: it picks candidates for the configured location,
// brings up one tunnel at a time, and replaces it when it stops answering.
type Supervisor struct {
	set                                    Settings
	setRaw                                 string
	clientKey                              []byte
	settingsPath, snapshotPath, statusPath string
	configPath, pidPath, singboxPath       string
	masquePath                             string
	child                                  *Child
	masque                                 *Child
	udptcp                                 *UDPOverTCP
	lwo                                    *LwoForwarder
	st                                     Status
	tried                                  []string
	hup                                    chan os.Signal
	lastRefresh                            time.Time
	checks                                 int
	failures                               map[string]int
	rtts                                   map[string]time.Duration
	lastRTT                                time.Duration
	probeRTT                               time.Duration
	explore                                bool
	connectedAt                            time.Time
	health                                 HealthClient
}

func (a *App) run() {
	settingsPath, snapshotPath, statusPath, configPath, pidPath, singboxPath := a.paths()
	if err := os.MkdirAll(a.runDir, 0o700); err != nil {
		log.Fatalf("mkdir %s: %v", a.runDir, err)
	}
	if err := os.Chmod(a.runDir, 0o700); err != nil {
		log.Fatalf("chmod %s: %v", a.runDir, err)
	}
	if err := os.Chmod(settingsPath, 0o600); err != nil {
		log.Fatalf("protect %s: %v", settingsPath, err)
	}
	s := &Supervisor{settingsPath: settingsPath, snapshotPath: snapshotPath, statusPath: statusPath,
		configPath: configPath, pidPath: pidPath, singboxPath: singboxPath, masquePath: a.dir + "/masque-forwarder"}
	if _, err := os.Stat(singboxPath); err != nil {
		log.Fatalf("sing-box binary not found at %s", singboxPath)
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		log.Fatalf("read %s: %v", settingsPath, err)
	}
	set, err := parseSettings(string(raw))
	if err != nil {
		log.Fatalf("%s: %v", settingsPath, err)
	}
	if _, s.clientKey, err = wgPublicKey(set.WGPrivateKey); err != nil {
		log.Fatalf("%s: %v", settingsPath, err)
	}
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	defer os.Remove(pidPath)

	s.hup = make(chan os.Signal, 1)
	signal.Notify(s.hup, syscall.SIGHUP)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-term
		log.Printf("mvctl: stopping")
		s.stopAll()
		os.Exit(0)
	}()

	log.Printf("mvctl %s starting (dir %s, run dir %s)", version, a.dir, a.runDir)
	for {
		if err := s.round(); err != nil {
			s.st.State = "error"
			s.st.LastError = err.Error()
			s.st.Pid = os.Getpid()
			s.st.Since = time.Now().UTC().Format(time.RFC3339)
			_ = writeJSON(s.statusPath, s.st)
			log.Printf("mvctl: %v", err)
			s.wait(20 * time.Second)
		}
	}
}

// round reads settings and the relay list, then works through the candidates until a tunnel is
// up and lost again. It returns an error for configuration problems; otherwise it returns nil and
// has already waited as long as it wants to before the next round.
func (s *Supervisor) round() error {
	raw, err := os.ReadFile(s.settingsPath)
	if err != nil {
		return err
	}
	set, err := parseSettings(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", s.settingsPath, err)
	}
	_, clientKey, err := wgPublicKey(set.WGPrivateKey)
	if err != nil {
		return fmt.Errorf("%s: %w", s.settingsPath, err)
	}
	s.setRaw, s.set, s.clientKey = string(raw), set, clientKey

	snap, err := loadSnapshot(s.snapshotPath)
	if err != nil {
		return err
	}
	cands := plan(resolve(snap, set.Location, set.MaxRelays), set.Methods)
	rankCandidatesWithLatency(cands, s.failures, s.rtts, s.explore)
	s.explore = false
	s.tried = nil
	s.st.Location = set.Location
	if len(cands) == 0 {
		log.Printf("location %q: no relays match", set.Location)
		s.setState("searching", fmt.Sprintf("no relays match location %q", set.Location))
		if !s.settingsChanged() {
			s.wait(20 * time.Second)
		}
		return nil
	}
	log.Printf("location %q: %d candidate(s)", set.Location, len(cands))

	for i, c := range cands {
		if s.settingsChanged() {
			return nil
		}
		s.st.Relay, s.st.Country, s.st.City, s.st.Method = c.Relay.Hostname, c.Relay.Country, c.Relay.City, c.Method
		s.st.ExitIP = ""
		s.setState("searching", "")
		log.Printf("trying %s (%s / %s) via %s [%d/%d]", c.Relay.Hostname, c.Relay.Country, c.Relay.City, c.Method, i+1, len(cands))
		ok, detail := s.try(c)
		if !ok {
			s.recordFailure(c)
			log.Printf("failed %s via %s: %s", c.Relay.Hostname, c.Method, detail)
			s.tried = append(s.tried, fmt.Sprintf("%s/%s: %s", c.Relay.Hostname, c.Method, detail))
			s.setState("searching", "")
			continue
		}
		log.Printf("CONNECTED %s via %s (%s)", c.Relay.Hostname, c.Method, detail)
		s.recordLatency(c, s.probeRTT)
		s.connectedAt = time.Now()
		delete(s.failures, candidateKey(c))
		s.tried = nil
		s.checks = 0
		s.setState("connected", "")
		s.updateExitIP()
		reason := s.monitor(c)
		s.recordFailureForReason(c, reason)
		log.Printf("LOST %s via %s: %s", c.Relay.Hostname, c.Method, reason)
		s.stopAll()
		s.tried = []string{fmt.Sprintf("%s/%s lost: %s", c.Relay.Hostname, c.Method, reason)}
		if s.settingsChanged() {
			return nil
		}
		s.setState("searching", "")
		return nil // a new round starts at once with a freshly shuffled list
	}
	s.stopAll()
	log.Printf("location %q: no candidate worked, retrying in %s", set.Location, 30*time.Second)
	s.setState("searching", "no working relay in the last round")
	if !s.settingsChanged() {
		s.wait(30 * time.Second)
	}
	return nil
}

func candidateKey(c Candidate) string {
	if c.Endpoint != "" {
		return c.Relay.Hostname + "/" + c.Method + "/" + c.Endpoint
	}
	return c.Relay.Hostname + "/" + c.Method
}

func rankCandidates(candidates []Candidate, failures map[string]int) {
	rankCandidatesWithLatency(candidates, failures, nil, false)
}

func methodStealthPenalty(method string) time.Duration {
	switch method {
	case "lwo2":
		return 0
	case "lwo":
		return 25 * time.Millisecond
	case "quic":
		return 75 * time.Millisecond
	case "ss":
		return 150 * time.Millisecond
	case "tcp":
		return 500 * time.Millisecond
	default:
		return time.Second
	}
}

func rankCandidatesWithLatency(candidates []Candidate, failures map[string]int, rtts map[string]time.Duration, explore bool) {
	score := func(c Candidate) (time.Duration, bool) {
		rtt, ok := rtts[candidateKey(c)]
		if !ok || rtt <= 0 {
			return 0, false
		}
		return rtt + methodStealthPenalty(c.Method), true
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		fi, fj := failures[candidateKey(candidates[i])], failures[candidateKey(candidates[j])]
		if fi != fj {
			return fi < fj
		}
		si, ki := score(candidates[i])
		sj, kj := score(candidates[j])
		if ki != kj {
			if explore {
				return !ki
			}
			return ki
		}
		if ki && si != sj {
			return si < sj
		}
		return false
	})
}

func (s *Supervisor) recordLatency(c Candidate, rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	if s.rtts == nil {
		s.rtts = map[string]time.Duration{}
	}
	key := candidateKey(c)
	previous := s.rtts[key]
	if previous <= 0 {
		s.rtts[key] = rtt
	} else {
		s.rtts[key] = (previous*3 + rtt) / 4
	}
	s.lastRTT = rtt
}

func (s *Supervisor) recordFailure(c Candidate) {
	if s.failures == nil {
		s.failures = map[string]int{}
	}
	key := candidateKey(c)
	if s.failures[key] < 3 {
		s.failures[key]++
	}
}

func (s *Supervisor) recordFailureForReason(c Candidate, reason string) {
	if reason != "settings changed" && reason != "periodic reselection" {
		s.recordFailure(c)
	}
}

// try brings up one candidate and waits for the tunnel to answer. On success the tunnel stays up.
func (s *Supervisor) try(c Candidate) (bool, string) {
	s.stopAll()
	if c.Method == "lwo" || c.Method == "lwo2" {
		serverKey, err := parseKey(c.Relay.PublicKey)
		if err != nil {
			return false, "relay public key: " + err.Error()
		}
		listen := net.JoinHostPort(localPeerAddr, strconv.Itoa(s.set.LWOListenPort))
		server := net.JoinHostPort(c.Relay.IPv4, strconv.Itoa(s.set.LWOPort))
		var f *LwoForwarder
		if c.Method == "lwo2" {
			f = NewLwoForwarderV2(listen, server, serverKey, log.Default())
		} else {
			f = NewLwoForwarder(listen, server, serverKey, s.clientKey, log.Default())
		}
		if err := f.Start(); err != nil {
			return false, "LWO forwarder: " + err.Error() + " (is UDP port busy? set LWO_LISTEN_PORT in settings.conf)"
		}
		s.lwo = f
	}
	if c.Method == "quic" {
		if !c.Relay.hasQUIC() {
			return false, "relay has no complete QUIC configuration"
		}
		if !relayIPv4(c.Endpoint) {
			return false, "relay has no QUIC IPv4 address"
		}
		cmd := exec.Command(s.masquePath,
			"--target-addr", net.JoinHostPort(c.Relay.IPv4, strconv.Itoa(s.set.PlainPort)),
			"--server-addr", net.JoinHostPort(c.Endpoint, strconv.Itoa(s.set.QUICPort)),
			"--server-hostname", c.Relay.QUIC.Domain,
			"--bind-addr", net.JoinHostPort(localPeerAddr, strconv.Itoa(s.set.LWOListenPort)),
			"--mtu", "1380", "--connect-timeout", strconv.FormatInt(int64(s.set.ConnectTimeout/time.Second), 10),
			"--auth-stdin")
		cmd.Stdin = strings.NewReader("Bearer " + c.Relay.QUIC.Token + "\n")
		ch, err := startProcess(cmd)
		if err != nil {
			return false, "start masque-forwarder: " + err.Error()
		}
		s.masque = ch
	}
	if c.Method == "tcp" {
		f, err := StartUDPOverTCP(net.JoinHostPort(localPeerAddr, strconv.Itoa(s.set.LWOListenPort)),
			net.JoinHostPort(c.Relay.IPv4, strconv.Itoa(s.set.TCPPort)))
		if err != nil {
			return false, "UDP-over-TCP forwarder: " + err.Error()
		}
		s.udptcp = f
	}
	cfg, err := buildConfig(s.set, c)
	if err != nil {
		return false, err.Error()
	}
	if err := writeJSON(s.configPath, cfg); err != nil {
		return false, "write config: " + err.Error()
	}
	if err := checkConfig(s.singboxPath, s.configPath); err != nil {
		return false, err.Error()
	}
	ch, err := StartChild(s.singboxPath, s.configPath)
	if err != nil {
		return false, "start sing-box: " + err.Error()
	}
	s.child = ch

	deadline := time.Now().Add(s.set.ConnectTimeout)
	last := "not probed yet"
	for time.Now().Before(deadline) {
		select {
		case <-time.After(time.Second):
		case <-s.hup:
		}
		if s.masque != nil && s.masque.Exited() {
			return false, "masque-forwarder exited: " + s.masque.Err()
		}
		if s.udptcp != nil && s.udptcp.Exited() {
			return false, "UDP-over-TCP forwarder exited: " + s.udptcp.Err()
		}
		if ch.Exited() {
			return false, "sing-box exited: " + ch.Err()
		}
		started := time.Now()
		if ok, detail, _ := s.health.probe(s.set); ok {
			s.probeRTT = time.Since(started)
			return true, detail
		} else {
			last = detail
		}
	}
	return false, "no tunnel within " + s.set.ConnectTimeout.String() + ": " + last
}

// monitor keeps the connected tunnel under observation. It returns the reason it was lost.
func (s *Supervisor) monitor(c Candidate) string {
	fails := 0
	for {
		select {
		case <-time.After(s.set.CheckInterval):
		case <-s.hup:
		}
		if s.settingsChanged() {
			return "settings changed"
		}
		if s.masque != nil && s.masque.Exited() {
			return "masque-forwarder exited: " + s.masque.Err()
		}
		if s.udptcp != nil && s.udptcp.Exited() {
			return "UDP-over-TCP forwarder exited: " + s.udptcp.Err()
		}
		if s.child.Exited() {
			return "sing-box exited: " + s.child.Err()
		}
		if s.set.ReselectInterval > 0 && !s.connectedAt.IsZero() && time.Since(s.connectedAt) >= s.set.ReselectInterval {
			s.explore = true
			return "periodic reselection"
		}
		if time.Since(s.lastRefresh) > 24*time.Hour {
			s.refresh()
		}
		started := time.Now()
		ok, detail, _ := s.health.probe(s.set)
		if ok {
			s.recordLatency(c, time.Since(started))
			fails = 0
			s.setState("connected", "")
			s.checks++
			if s.st.ExitIP == "" || s.checks%20 == 0 {
				s.updateExitIP()
			}
			continue
		}
		fails++
		log.Printf("check %d/%d failed on %s via %s: %s", fails, s.set.FailThreshold, c.Relay.Hostname, c.Method, detail)
		if fails >= s.set.FailThreshold {
			return "checks failed: " + detail
		}
	}
}

func (s *Supervisor) refresh() {
	if err := refreshSnapshot(s.snapshotPath, s.set.SocksAddr); err != nil {
		log.Printf("relay list refresh failed: %v (retry in 1h)", err)
		s.lastRefresh = time.Now().Add(-23 * time.Hour)
		return
	}
	s.lastRefresh = time.Now()
	log.Printf("relay list refreshed from %s", relayAPI)
}

func (s *Supervisor) updateExitIP() {
	if ip := s.health.exitIP(s.set); ip != "" && ip != s.st.ExitIP {
		s.st.ExitIP = ip
		s.setState(s.st.State, s.st.LastError)
	}
}

func (s *Supervisor) stopAll() {
	s.health.Close()
	s.child.Stop()
	s.child = nil
	s.masque.Stop()
	s.masque = nil
	if s.udptcp != nil {
		s.udptcp.Close()
		s.udptcp = nil
	}
	if s.lwo != nil {
		s.lwo.Close()
		s.lwo = nil
	}
}

func (s *Supervisor) setState(state, errMsg string) {
	if s.st.State != state {
		s.st.Since = time.Now().UTC().Format(time.RFC3339)
	}
	s.st.State, s.st.LastError, s.st.Pid = state, errMsg, os.Getpid()
	s.st.RTTMillis = s.lastRTT.Milliseconds()
	s.st.LastRound = append([]string(nil), s.tried...)
	_ = writeJSON(s.statusPath, s.st)
}

func (s *Supervisor) settingsChanged() bool {
	raw, err := os.ReadFile(s.settingsPath)
	return err == nil && string(raw) != s.setRaw
}

func (s *Supervisor) wait(d time.Duration) {
	select {
	case <-time.After(d):
	case <-s.hup:
	}
}

func parseKey(b64 string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(b64); err == nil {
			if len(k) != 32 {
				return nil, fmt.Errorf("decodes to %d bytes, want 32", len(k))
			}
			return k, nil
		}
	}
	return nil, fmt.Errorf("not a base64 key")
}
