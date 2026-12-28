package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const offlineAfter = 35 * time.Second

type siteState struct {
	cfg  Site // Name, Agent, Key are fixed; Endpoints change at runtime (guarded by mu)
	key  []byte
	addr *net.UDPAddr

	mu        sync.Mutex
	lastHB    time.Time
	online    bool
	agentInfo json.RawMessage
	report    agentReport
	skew      time.Duration // agent clock minus hub clock (approx., includes one-way delay)

	discoveryOut atomic.Uint64 // Core datagrams sent to this site
	repliesIn    atomic.Uint64 // endpoint datagrams received from this site
	rejected     atomic.Uint64 // packets that failed auth/skew
}

type Hub struct {
	cfg     *Config
	cfgPath string
	cfgMu   sync.Mutex // serializes config edits
	events  *eventLog
	web     *webUI
	lanIP   net.IP
	lanNet  *net.IPNet
	bcast   net.IP
	cores   []net.IP
	coreOK  map[string]bool
	sites   []*siteState
	byIP    map[string]*siteState

	tun  *net.UDPConn
	ls   map[byte]*net.UDPConn // discovery listeners by protocol
	raw  *rawSender
	l2   *l2Sender
	si   *standInMgr
	roon *roonClient

	namesMu sync.Mutex
	names   map[string]string // normalized device name (as it announces itself) -> site
	dd      *dedup

	macMu   sync.Mutex
	coreMAC map[string]net.HardwareAddr // Core IP -> MAC, for multicast-to-unicast delivery
	macAt   time.Time

	delivered atomic.Uint64 // datagrams handed to the Core
	started   time.Time
}

func NewHub(cfg *Config, cfgPath string) (*Hub, error) {
	h := &Hub{cfg: cfg, cfgPath: cfgPath, coreOK: map[string]bool{}, byIP: map[string]*siteState{}, ls: map[byte]*net.UDPConn{},
		dd: newDedup(250 * time.Millisecond), started: time.Now(), events: newEventLog(300)}
	var err error
	if h.lanIP, h.lanNet, err = ifaceIPv4(cfg.Interface); err != nil {
		return nil, err
	}
	h.bcast = broadcastAddr(h.lanNet)
	for _, s := range cfg.CoreIPs {
		ip := net.ParseIP(s).To4()
		h.cores = append(h.cores, ip)
		h.coreOK[ip.String()] = true
	}
	h.si = newStandInMgr(h)
	if cfg.StandInRange != "" {
		active := map[string]bool{}
		for _, s := range cfg.Sites {
			for _, e := range s.Endpoints {
				if e.StandIn != "" && !e.Paused && e.Has("airplay") {
					active[e.StandIn] = true
				}
			}
		}
		h.si.restore(active) // keep forwarding from the last run: no silence across restarts
		pool, _ := parseRange(cfg.StandInRange)
		if !h.lanNet.Contains(pool[0]) || !h.lanNet.Contains(pool[len(pool)-1]) {
			return nil, fmt.Errorf("stand-in range %s is not on the hub's network %s", cfg.StandInRange, h.lanNet)
		}
		if changed, err := assignStandIns(cfg.Sites, cfg.StandInRange); err != nil {
			log.Printf("[hub] %v", err)
		} else if changed {
			if err := updateConfigFile(cfgPath, "sites", cfg.Sites); err != nil {
				log.Printf("[hub] saving stand-in assignments: %v", err)
			}
		}
	}
	for _, s := range cfg.Sites {
		key, _ := parseKey(s.Key)
		addr, _ := net.ResolveUDPAddr("udp4", s.Agent)
		st := &siteState{cfg: s, key: key, addr: addr}
		h.sites = append(h.sites, st)
		h.byIP[addr.IP.String()] = st
	}
	if h.l2, err = newL2Sender(cfg.Interface); err != nil {
		return nil, err
	}
	if h.raw, err = newRawSender(h.l2.mtu); err != nil {
		return nil, err
	}
	tunAddr, err := net.ResolveUDPAddr("udp4", cfg.TunnelListen)
	if err != nil {
		return nil, err
	}
	if h.tun, err = net.ListenUDP("udp4", tunAddr); err != nil {
		return nil, fmt.Errorf("tunnel listen: %w", err)
	}
	for _, p := range protocols {
		c, err := listenShared(p.Port)
		if err != nil {
			return nil, fmt.Errorf("%s listen :%d: %w", p.Name, p.Port, err)
		}
		if err := joinGroup(c, p.Group, h.lanIP); err != nil {
			return nil, fmt.Errorf("%s join %s: %w", p.Name, p.Group, err)
		}
		h.ls[p.ID] = c
	}
	return h, nil
}

func (h *Hub) Run() {
	log.Printf("[hub] %s on %s (%s), cores %v, delivery=%s, tunnel %s, %d site(s)",
		version, h.cfg.Interface, h.lanIP, h.cfg.CoreIPs, h.cfg.CoreDelivery, h.cfg.TunnelListen, len(h.sites))
	for _, s := range h.sites {
		log.Printf("[hub] site %s -> agent %s, %d endpoint(s)", s.cfg.Name, s.addr, len(s.endpoints()))
	}
	h.events.add("", "Hub %s started", version)
	go h.statusServer()
	go h.webServer()
	h.roon = newRoonClient(h)
	go h.roon.run()
	go h.watchdog()
	for i := range protocols {
		go h.captureLoop(&protocols[i])
	}
	h.tunnelLoop()
}

// captureLoop: discovery sent by the Core on the hub LAN -> every site sharing endpoints of that protocol.
func (h *Hub) captureLoop(p *protoDef) {
	c := h.ls[p.ID]
	buf := make([]byte, 65535)
	for {
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("[hub] %s read: %v", p.Name, err)
		}
		ip := src.IP.To4()
		if !h.coreOK[ip.String()] {
			continue
		}
		pkt := fromCore(p, buf[:n])
		if pkt == nil {
			continue
		}
		if h.dd.dup(ip, uint16(src.Port), pkt) {
			continue
		}
		for _, s := range h.sites {
			if !siteHas(s.activeEndpoints(), p.Name) {
				continue
			}
			h.events.addThrottled("search:"+p.Name+":"+s.cfg.Name, time.Minute, s.cfg.Name, "Core searched for %s devices → sent to %s", protoLabel(p.Name), s.cfg.Name)
			m := &Msg{Type: TypeDiscovery, Proto: p.ID, SrcIP: ip, SrcPort: uint16(src.Port), DstPort: uint16(p.Port), Payload: pkt}
			s.mu.Lock()
			addr := s.addr
			s.mu.Unlock()
			if _, err := h.tun.WriteToUDP(Encode(s.key, m), addr); err == nil {
				s.discoveryOut.Add(1)
			}
			if h.cfg.Debug {
				log.Printf("[hub] %s core %s:%d -> site %s (%d bytes)", p.Name, ip, src.Port, s.cfg.Name, len(pkt))
			}
		}
	}
}

func (h *Hub) tunnelLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := h.tun.ReadFromUDP(buf)
		if err != nil {
			log.Fatalf("[hub] tunnel read: %v", err)
		}
		s := h.byIP[src.IP.To4().String()]
		if s == nil {
			continue // not one of our agents
		}
		m, err := Decode(s.key, buf[:n], time.Now())
		if err != nil {
			if s.rejected.Add(1)%50 == 1 {
				log.Printf("[hub] site %s: rejected packet from %s: %v", s.cfg.Name, src, err)
			}
			continue
		}
		switch m.Type {
		case TypeHeartbeat:
			h.onHeartbeat(s, src, m)
		case TypeReply:
			s.repliesIn.Add(1)
			h.deliverToCore(s, m)
		}
	}
}

func (h *Hub) onHeartbeat(s *siteState, src *net.UDPAddr, m *Msg) {
	s.mu.Lock()
	wasOnline := s.online
	s.lastHB, s.online = time.Now(), true
	s.skew = m.Time.Sub(time.Now())
	s.agentInfo = json.RawMessage(m.Payload)
	var rep agentReport
	if json.Unmarshal(m.Payload, &rep) == nil {
		s.report = rep
	}
	s.addr = src // follow the agent's actual source port
	s.mu.Unlock()
	if !wasOnline {
		log.Printf("[hub] site %s agent ONLINE (%s)", s.cfg.Name, src)
		h.events.add(s.cfg.Name, "%s agent online (%s)", s.cfg.Name, src.IP)
	}
	h.pushConfig(s)
}

// pushConfig sends the site's current allow-list to its agent.
func (h *Hub) pushConfig(s *siteState) {
	cfg, _ := json.Marshal(map[string]any{"endpoints": s.activeEndpoints(), "update": h.offerFor(s)})
	s.mu.Lock()
	addr := s.addr
	s.mu.Unlock()
	h.tun.WriteToUDP(Encode(s.key, &Msg{Type: TypeConfig, Payload: cfg}), addr)
}

// standInFor returns the stand-in address of the AirPlay endpoint the agent last saw at ip.
func (s *siteState) standInFor(ip net.IP) net.IP {
	s.mu.Lock()
	defer s.mu.Unlock()
	ipStr := ip.String()
	mac := ""
	for _, r := range s.report.Endpoints {
		for _, x := range r.IPs {
			if x == ipStr {
				mac = r.MAC
			}
		}
	}
	for _, e := range s.cfg.Endpoints {
		if (e.MAC == mac && mac != "" || e.AdvertiseIP == ipStr) && e.StandIn != "" && !e.Paused && e.Has("airplay") {
			return net.ParseIP(e.StandIn).To4()
		}
	}
	return nil
}

// activeEndpoints is the allow-list the agent gets: paused devices are left out.
func (s *siteState) activeEndpoints() []Endpoint {
	var out []Endpoint
	for _, e := range s.endpoints() {
		if !e.Paused {
			out = append(out, e)
		}
	}
	if out == nil {
		out = []Endpoint{}
	}
	return out
}

func (s *siteState) endpoints() []Endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Endpoint(nil), s.cfg.Endpoints...)
}

// nameForIP finds which shared endpoint the agent last reported at this IP.
func (s *siteState) nameForIP(ip string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.cfg.Endpoints {
		if e.AdvertiseIP == ip {
			return e.Name
		}
	}
	for _, e := range s.report.Endpoints {
		for _, x := range e.IPs {
			if x == ip {
				return e.Name
			}
		}
	}
	return ip
}

// deliverToCore hands an endpoint's datagram to the Core with the endpoint's own address
// as the source, so the Core answers / connects to the endpoint directly over the VPN.
func (h *Hub) deliverToCore(s *siteState, m *Msg) {
	p := protoByID(m.Proto)
	if p == nil || m.SrcIP == nil || h.lanNet.Contains(m.SrcIP) {
		return // unknown protocol, or a remote site trying to impersonate a local address
	}
	if h.dd.dup(m.SrcIP, m.SrcPort, m.Payload) {
		return
	}
	h.learnNames(s.cfg.Name, p, m.Payload)
	ipStr := m.SrcIP.String()
	h.events.addThrottled("ep:"+s.cfg.Name+":"+ipStr+":"+p.Name, time.Minute, s.cfg.Name, "%s (%s, %s) → Core: %s discovery", s.nameForIP(ipStr), ipStr, s.cfg.Name, protoLabel(p.Name))
	// mDNS: Roon only takes AirPlay announcements that arrive addressed to the mDNS group.
	// Send exactly that, but in a frame addressed to the Core's MAC, so only the Core gets it.
	var mdnsSrc net.IP // sender the Core will see for an AirPlay announcement
	if p.ID == ProtoMDNS {
		// With a stand-in: announce from it, A record rewritten to it, NAT to the device.
		// Without one: announce from the hub (Roon lists it, but can't stream to it).
		// Either way remote IPv6 is dropped: unreachable over an IPv4 VPN.
		var pkt []byte
		if si := s.standInFor(m.SrcIP); si != nil {
			pkt = mdnsRewrite(m.Payload, m.SrcIP, si)
			mdnsSrc = si
			h.si.learn(si.String(), m.SrcIP.String())
		} else {
			pkt = mdnsStripAAAA(m.Payload)
			mdnsSrc = h.lanIP
		}
		if pkt == nil {
			return
		}
		m.Payload = pkt
	}
	if p.ID == ProtoMDNS && h.cfg.CoreDelivery != "broadcast" {
		for _, c := range h.cores {
			mac := h.coreMACFor(c)
			var err error
			// Sender = the hub's own LAN address. Roon (like RFC 6762 §11 suggests) only trusts
			// address records from an on-link sender; the records inside still give the
			// remote device's own IP, which is what Roon connects to.
			if mac != nil {
				err = h.l2.send(mac, mdnsSrc, uint16(p.Port), p.Group, uint16(p.Port), m.Payload)
			} else {
				err = h.raw.send(mdnsSrc, uint16(p.Port), c, uint16(p.Port), m.Payload) // fallback
			}
			if err != nil {
				log.Printf("[hub] deliver %s %s:%d -> %s failed: %v", p.Name, m.SrcIP, m.SrcPort, c, err)
				continue
			}
			h.delivered.Add(1)
		}
		return
	}
	// Sonos/SSDP: like AirPlay, Roon appears to ignore discovery from an off-link sender, so
	// hand it over from the hub's own LAN address. The LOCATION URL inside still points at the
	// remote speaker. Search answers go to the Core's search port; NOTIFY announcements go to
	// the SSDP group in a frame for the Core's MAC only.
	if p.ID == ProtoSSDP && h.cfg.CoreDelivery != "broadcast" {
		for _, c := range h.cores {
			var err error
			if m.DstPort == uint16(p.Port) {
				if mac := h.coreMACFor(c); mac != nil {
					err = h.l2.send(mac, h.lanIP, uint16(p.Port), p.Group, uint16(p.Port), m.Payload)
				} else {
					err = h.raw.send(h.lanIP, uint16(p.Port), c, uint16(p.Port), m.Payload)
				}
			} else {
				err = h.raw.send(h.lanIP, m.SrcPort, c, m.DstPort, m.Payload)
			}
			if err != nil {
				log.Printf("[hub] deliver %s %s:%d -> %s failed: %v", p.Name, m.SrcIP, m.SrcPort, c, err)
				continue
			}
			h.delivered.Add(1)
		}
		return
	}
	var dsts []net.IP
	if h.cfg.CoreDelivery == "broadcast" {
		dsts = []net.IP{h.bcast, p.Group}
	} else {
		dsts = h.cores
	}
	for _, d := range dsts {
		if err := h.raw.send(m.SrcIP, m.SrcPort, d, m.DstPort, m.Payload); err != nil {
			log.Printf("[hub] deliver %s %s:%d -> %s failed: %v", p.Name, m.SrcIP, m.SrcPort, d, err)
			continue
		}
		h.delivered.Add(1)
	}
	if h.cfg.Debug {
		log.Printf("[hub] %s site %s endpoint %s:%d -> core :%d (%d bytes)", p.Name, s.cfg.Name, m.SrcIP, m.SrcPort, m.DstPort, len(m.Payload))
	}
}

func (h *Hub) watchdog() {
	for range time.Tick(10 * time.Second) {
		for _, s := range h.sites {
			s.mu.Lock()
			if s.online && time.Since(s.lastHB) > offlineAfter {
				s.online = false
				log.Printf("[hub] site %s agent OFFLINE (no heartbeat for %s)", s.cfg.Name, offlineAfter)
				h.events.add(s.cfg.Name, "%s agent OFFLINE (no heartbeat for %s)", s.cfg.Name, offlineAfter)
			}
			s.mu.Unlock()
		}
	}
}

func siteHas(eps []Endpoint, proto string) bool {
	for _, e := range eps {
		if e.Has(proto) {
			return true
		}
	}
	return false
}

// --- status API (P1: JSON on localhost; P2 adds the web UI) ---

type siteStatus struct {
	Name         string          `json:"name"`
	Agent        string          `json:"agent_addr"`
	Online       bool            `json:"online"`
	LastSeenSec  float64         `json:"last_heartbeat_sec"`
	DiscoveryOut uint64          `json:"core_discovery_sent"`
	RepliesIn    uint64          `json:"endpoint_packets_received"`
	Rejected     uint64          `json:"rejected_packets"`
	Allowed      []Endpoint      `json:"allowed_endpoints"`
	AgentInfo    json.RawMessage `json:"agent,omitempty"`
}

func (h *Hub) status() map[string]any {
	var sites []siteStatus
	for _, s := range h.sites {
		s.mu.Lock()
		ss := siteStatus{
			Name: s.cfg.Name, Agent: s.addr.String(), Online: s.online,
			DiscoveryOut: s.discoveryOut.Load(), RepliesIn: s.repliesIn.Load(), Rejected: s.rejected.Load(),
			Allowed: append([]Endpoint(nil), s.cfg.Endpoints...), AgentInfo: s.agentInfo,
		}
		if !s.lastHB.IsZero() {
			ss.LastSeenSec = float64(int(time.Since(s.lastHB).Seconds()*10)) / 10
		}
		s.mu.Unlock()
		sites = append(sites, ss)
	}
	return map[string]any{
		"role": "hub", "version": version, "uptime_sec": int(time.Since(h.started).Seconds()),
		"cores": h.cfg.CoreIPs, "core_delivery": h.cfg.CoreDelivery,
		"delivered_to_core": h.delivered.Load(), "sites": sites,
	}
}

func (h *Hub) statusServer() {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(h.status())
	})
	if err := http.ListenAndServe(h.cfg.StatusListen, mux); err != nil {
		log.Printf("[hub] status server: %v", err)
	}
}

// coreMACFor returns the Core's MAC from the neighbor table (refreshed at most every 30 s,
// so a Core that moves to new hardware is followed).
func (h *Hub) coreMACFor(ip net.IP) net.HardwareAddr {
	h.macMu.Lock()
	defer h.macMu.Unlock()
	if h.coreMAC == nil || time.Since(h.macAt) > 30*time.Second {
		h.coreMAC = map[string]net.HardwareAddr{}
		h.macAt = time.Now()
		for _, c := range h.cores {
			if mac := macOf(h.cfg.Interface, c); mac != nil {
				h.coreMAC[c.String()] = mac
			}
		}
	}
	return h.coreMAC[ip.String()]
}

// restartSoon exits after the current response is sent; systemd (Restart=always) or the
// container runtime starts the hub again with the saved config.
func restartSoon(why string) {
	go func() {
		time.Sleep(700 * time.Millisecond)
		log.Printf("[hub] restarting: %s", why)
		os.Exit(0)
	}()
}

// learnNames remembers the names remote devices announce (AirPlay instance names, Roon Ready
// SOOD names), so the web admin can tell which Roon zones are remote.
func (h *Hub) learnNames(site string, p *protoDef, pkt []byte) {
	var names []string
	switch p.ID {
	case ProtoMDNS:
		names = airplayNames(pkt)
	case ProtoRAAT:
		if _, props, ok := soodDecode(pkt); ok {
			for k, v := range props {
				if strings.Contains(k, "name") && v != "" {
					names = append(names, v)
				}
			}
		}
	}
	if len(names) == 0 {
		return
	}
	h.namesMu.Lock()
	defer h.namesMu.Unlock()
	h.loadNamesLocked()
	changed := false
	for _, n := range names {
		if k := normName(n); h.names[k] != site {
			h.names[k] = site
			changed = true
		}
	}
	if changed { // keep across restarts: a connected Roon Ready device may not announce for weeks
		if b, err := json.MarshalIndent(h.names, "", "  "); err == nil {
			os.WriteFile(h.namesPath(), append(b, '\n'), 0o600)
		}
	}
}

func (h *Hub) namesPath() string { return filepath.Join(filepath.Dir(h.cfgPath), "learned-names.json") }

func (h *Hub) loadNamesLocked() {
	if h.names != nil {
		return
	}
	h.names = map[string]string{}
	if b, err := os.ReadFile(h.namesPath()); err == nil {
		json.Unmarshal(b, &h.names)
	}
}

func (h *Hub) remoteNames() map[string]string {
	out := map[string]string{}
	for _, s := range h.sites {
		for _, e := range s.endpoints() {
			out[normName(e.Name)] = s.cfg.Name
		}
	}
	h.namesMu.Lock()
	defer h.namesMu.Unlock()
	h.loadNamesLocked()
	for k, v := range h.names {
		out[k] = v
	}
	return out
}

// normName lower-cases a device name and drops a trailing "(Model)" that Roon adds,
// e.g. "Dining Room Sonos (Sonos Five)" -> "dining room sonos".
func normName(n string) string {
	n = strings.TrimSpace(n)
	if i := strings.LastIndex(n, " ("); i > 0 && strings.HasSuffix(n, ")") {
		n = n[:i]
	}
	return strings.ToLower(strings.TrimSpace(n))
}
