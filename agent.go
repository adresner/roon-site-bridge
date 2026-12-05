package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type epState struct {
	Endpoint
	IP       net.IP
	LastSeen time.Time
}

type Agent struct {
	cfg    *Config
	key    []byte
	hub    *net.UDPAddr
	lanIP  net.IP
	lanNet *net.IPNet

	tun  *net.UDPConn
	raat *net.UDPConn
	dd   *dedup

	mu        sync.Mutex
	eps       map[string]*epState // by MAC
	byIP      map[string]*epState
	gotConfig bool
	lastHubRx time.Time
	lastARP   time.Time
	lastSweep time.Time

	discIn    atomic.Uint64 // Core datagrams received from hub
	toEP      atomic.Uint64 // datagrams sent to endpoints
	repliesTx atomic.Uint64 // endpoint datagrams sent to hub
	started   time.Time
}

func NewAgent(cfg *Config) (*Agent, error) {
	a := &Agent{cfg: cfg, eps: map[string]*epState{}, byIP: map[string]*epState{}, dd: newDedup(250 * time.Millisecond), started: time.Now()}
	a.key, _ = parseKey(cfg.Key)
	var err error
	if a.hub, err = net.ResolveUDPAddr("udp4", cfg.Hub); err != nil {
		return nil, err
	}
	if a.lanIP, a.lanNet, err = ifaceIPv4(cfg.Interface); err != nil {
		return nil, err
	}
	tunAddr, err := net.ResolveUDPAddr("udp4", cfg.TunnelListen)
	if err != nil {
		return nil, err
	}
	if a.tun, err = net.ListenUDP("udp4", tunAddr); err != nil {
		return nil, fmt.Errorf("tunnel listen: %w", err)
	}
	if a.raat, err = listenShared(PortRAAT); err != nil {
		return nil, fmt.Errorf("raat listen: %w", err)
	}
	if err := joinGroup(a.raat, raatGroup, a.lanIP); err != nil {
		return nil, fmt.Errorf("join %s: %w", raatGroup, err)
	}
	return a, nil
}

func (a *Agent) logf(f string, v ...any) {
	log.Printf("[agent %s] "+f, append([]any{a.cfg.Site}, v...)...)
}

func (a *Agent) Run() {
	a.logf("%s on %s (%s), hub %s, tunnel %s", version, a.cfg.Interface, a.lanNet, a.hub, a.cfg.TunnelListen)
	go a.heartbeatLoop()
	go a.resolveLoop()
	go a.raatLoop()
	a.tunnelLoop()
}

// raatLoop: discovery from allowed endpoints on the LAN -> hub -> Core.
func (a *Agent) raatLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := a.raat.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("[agent] raat read: %v", err)
		}
		ip := src.IP.To4()
		if ip.Equal(a.lanIP) {
			continue
		}
		ep := a.lookupIP(ip)
		if ep == nil || !ep.Has("raat") || a.dd.dup(ip, uint16(src.Port), buf[:n]) {
			continue
		}
		a.mu.Lock()
		ep.LastSeen = time.Now()
		a.mu.Unlock()
		m := &Msg{Type: TypeReply, Proto: ProtoRAAT, SrcIP: ip, SrcPort: uint16(src.Port), DstPort: PortRAAT, Payload: buf[:n]}
		if _, err := a.tun.WriteToUDP(Encode(a.key, m), a.hub); err == nil {
			a.repliesTx.Add(1)
		}
		if a.cfg.Debug {
			a.logf("endpoint %s %s:%d -> hub (%d bytes)", ep.Name, ip, src.Port, n)
		}
	}
}

func (a *Agent) tunnelLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := a.tun.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("[agent] tunnel read: %v", err)
		}
		if !src.IP.Equal(a.hub.IP) {
			continue
		}
		m, err := Decode(a.key, buf[:n], time.Now())
		if err != nil {
			a.logf("rejected packet from hub: %v", err)
			continue
		}
		a.mu.Lock()
		a.lastHubRx = time.Now()
		a.mu.Unlock()
		switch m.Type {
		case TypeConfig:
			a.applyConfig(m.Payload)
		case TypeDiscovery:
			a.discIn.Add(1)
			a.deliverToEndpoints(m)
		}
	}
}

// deliverToEndpoints sends a Core datagram by unicast to each allowed endpoint.
// Nothing is ever broadcast on this LAN.
func (a *Agent) deliverToEndpoints(m *Msg) {
	if m.Proto != ProtoRAAT {
		return
	}
	a.mu.Lock()
	var dst []*epState
	for _, e := range a.eps {
		if e.Has("raat") && e.IP != nil {
			dst = append(dst, e)
		}
	}
	a.mu.Unlock()
	for _, e := range dst {
		if _, err := a.raat.WriteToUDP(m.Payload, &net.UDPAddr{IP: e.IP, Port: int(m.DstPort)}); err == nil {
			a.toEP.Add(1)
		}
		if a.cfg.Debug {
			a.logf("core %s:%d -> endpoint %s %s (%d bytes)", m.SrcIP, m.SrcPort, e.Name, e.IP, len(m.Payload))
		}
	}
}

func (a *Agent) applyConfig(p []byte) {
	var c struct {
		Endpoints []Endpoint `json:"endpoints"`
	}
	if err := json.Unmarshal(p, &c); err != nil {
		a.logf("bad config from hub: %v", err)
		return
	}
	a.mu.Lock()
	changed := !a.gotConfig || len(c.Endpoints) != len(a.eps)
	next := map[string]*epState{}
	for _, e := range c.Endpoints {
		mac, err := normMAC(e.MAC)
		if err != nil {
			continue
		}
		e.MAC = mac
		if old, ok := a.eps[mac]; ok {
			old.Endpoint = e
			next[mac] = old
		} else {
			next[mac] = &epState{Endpoint: e}
			changed = true
		}
	}
	a.eps, a.gotConfig = next, true
	a.rebuildIndexLocked()
	a.mu.Unlock()
	if changed {
		for _, e := range c.Endpoints {
			a.logf("allowed: %s (%s) %v", e.Name, e.MAC, e.Protocols)
		}
		a.resolve(true)
	}
}

func (a *Agent) rebuildIndexLocked() {
	a.byIP = map[string]*epState{}
	for _, e := range a.eps {
		if e.IP != nil {
			a.byIP[e.IP.String()] = e
		}
	}
}

func (a *Agent) lookupIP(ip net.IP) *epState {
	a.mu.Lock()
	e := a.byIP[ip.String()]
	stale := time.Since(a.lastARP) > 5*time.Second
	a.mu.Unlock()
	if e == nil && stale {
		a.resolve(false) // unknown sender: maybe an allowed device changed IP
		a.mu.Lock()
		e = a.byIP[ip.String()]
		a.mu.Unlock()
	}
	return e
}

func (a *Agent) resolveLoop() {
	for range time.Tick(15 * time.Second) {
		a.resolve(false)
	}
}

// resolve maps allowed MACs to their current IPs using the neighbor table.
// If an allowed device is missing, sweep the subnet (at most every 2 minutes) to refresh it.
func (a *Agent) resolve(forceSweep bool) {
	ents, err := readARP(a.cfg.Interface)
	if err != nil {
		return
	}
	ipByMAC := map[string]net.IP{}
	for _, e := range ents {
		ipByMAC[e.MAC] = e.IP
	}
	a.mu.Lock()
	a.lastARP = time.Now()
	missing := false
	for mac, e := range a.eps {
		ip := ipByMAC[mac]
		switch {
		case ip == nil:
			missing = true
		case e.IP == nil:
			a.logf("%s (%s) found at %s", e.Name, mac, ip)
		case !e.IP.Equal(ip):
			a.logf("%s (%s) moved %s -> %s", e.Name, mac, e.IP, ip)
		}
		if ip != nil {
			e.IP = ip
		}
	}
	a.rebuildIndexLocked()
	doSweep := missing && (forceSweep || time.Since(a.lastSweep) > 2*time.Minute)
	if doSweep {
		a.lastSweep = time.Now()
	}
	a.mu.Unlock()
	if doSweep {
		go func() {
			sweep(a.lanNet)
			time.Sleep(2 * time.Second)
			a.resolve(false)
		}()
	}
}

func (a *Agent) heartbeatLoop() {
	for {
		a.sendHeartbeat()
		time.Sleep(10 * time.Second)
	}
}

type epReport struct {
	Name        string   `json:"name"`
	MAC         string   `json:"mac"`
	IP          string   `json:"ip,omitempty"`
	Protocols   []string `json:"protocols"`
	LastSeenSec int      `json:"last_seen_sec"` // -1 = never
}

func (a *Agent) report() map[string]any {
	a.mu.Lock()
	var eps []epReport
	for _, e := range a.eps {
		r := epReport{Name: e.Name, MAC: e.MAC, Protocols: e.Protocols, LastSeenSec: -1}
		if e.IP != nil {
			r.IP = e.IP.String()
		}
		if !e.LastSeen.IsZero() {
			r.LastSeenSec = int(time.Since(e.LastSeen).Seconds())
		}
		eps = append(eps, r)
	}
	a.mu.Unlock()
	return map[string]any{
		"site": a.cfg.Site, "version": version, "lan_ip": a.lanIP.String(),
		"uptime_sec":        int(time.Since(a.started).Seconds()),
		"core_discovery_in": a.discIn.Load(),
		"sent_to_endpoints": a.toEP.Load(),
		"endpoint_pkts_out": a.repliesTx.Load(),
		"endpoints":         eps,
	}
}

func (a *Agent) sendHeartbeat() {
	p, _ := json.Marshal(a.report())
	a.tun.WriteToUDP(Encode(a.key, &Msg{Type: TypeHeartbeat, Payload: p}), a.hub)
	a.mu.Lock()
	last := a.lastHubRx
	a.mu.Unlock()
	if since := time.Since(last); time.Since(a.started) > 30*time.Second && since > 30*time.Second && since < 41*time.Second {
		a.logf("no reply from hub %s for 30s (check hub, VPN, keys, clocks)", a.hub)
	}
}
