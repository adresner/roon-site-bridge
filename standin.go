package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Stand-in addresses: Roon's AirPlay client takes a speaker's address from the *sender* of
// its mDNS announcement and only accepts senders on its own network. A remote speaker therefore
// gets a spare IP on the hub's LAN (its stand-in). The hub holds that IP, announces the speaker
// from it (A records rewritten to it), and kernel NAT forwards everything for the stand-in to the
// real remote speaker, and the speaker's own connections back to the Core.
//
//	Core ──► stand-in (hub) ──DNAT──► speaker      (source rewritten to the hub's IP)
//	Core ◄── stand-in (hub) ◄─DNAT─── speaker → hub (timing/control the speaker opens itself)

const nftTable = "rsb_standin"

type standInMgr struct {
	h     *Hub
	mu    sync.Mutex
	maps  map[string]string // stand-in IP -> current remote device IP
	ready bool              // forwarding sysctls set
}

func newStandInMgr(h *Hub) *standInMgr { return &standInMgr{h: h, maps: map[string]string{}} }

// State is saved so a hub restart or update picks up where it left off: forwarding stays in
// the kernel while the hub is down, and is re-checked (not torn down) when it starts.
func (m *standInMgr) statePath() string {
	return filepath.Join(filepath.Dir(m.h.cfgPath), "standin-state.json")
}

func (m *standInMgr) saveLocked() {
	if b, err := json.MarshalIndent(m.maps, "", "  "); err == nil {
		os.WriteFile(m.statePath(), append(b, '\n'), 0o600)
	}
}

// restore re-applies the saved mappings that are still wanted (stand-in in the configured range
// and assigned to an active AirPlay device), and removes the rest.
func (m *standInMgr) restore(active map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(m.statePath()); err == nil {
		json.Unmarshal(b, &saved)
	}
	for s, d := range saved {
		if active[s] {
			m.maps[s] = d
		}
	}
	if err := m.applyLocked(); err != nil {
		log.Printf("[standin] restore: %v", err)
		return
	}
	m.saveLocked()
	if len(m.maps) > 0 {
		log.Printf("[standin] restored %d stand-in(s) from the last run", len(m.maps))
	}
}

// parseRange parses "10.1.0.240-10.1.0.249" into the list of addresses.
func parseRange(s string) ([]net.IP, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), "-")
	lo, hi := net.ParseIP(strings.TrimSpace(a)).To4(), net.ParseIP(strings.TrimSpace(b)).To4()
	if !ok || lo == nil || hi == nil || !bytes.Equal(lo[:3], hi[:3]) || lo[3] > hi[3] {
		return nil, fmt.Errorf("stand-in range must look like 10.1.0.240-10.1.0.249 (same /24)")
	}
	var out []net.IP
	for i := int(lo[3]); i <= int(hi[3]); i++ {
		out = append(out, net.IPv4(lo[0], lo[1], lo[2], byte(i)).To4())
	}
	return out, nil
}

// assignStandIns gives every AirPlay endpoint without one a free address from the range.
// It returns true if anything changed (the caller saves the config).
func assignStandIns(sites []Site, rng string) (bool, error) {
	if rng == "" {
		return false, nil
	}
	pool, err := parseRange(rng)
	if err != nil {
		return false, err
	}
	used := map[string]bool{}
	for _, s := range sites {
		for _, e := range s.Endpoints {
			if e.StandIn != "" {
				used[e.StandIn] = true
			}
		}
	}
	changed := false
	for si := range sites {
		for ei := range sites[si].Endpoints {
			e := &sites[si].Endpoints[ei]
			if !e.Has("airplay") || e.StandIn != "" {
				continue
			}
			for _, ip := range pool {
				if !used[ip.String()] {
					e.StandIn = ip.String()
					used[e.StandIn] = true
					changed = true
					break
				}
			}
			if e.StandIn == "" {
				return changed, fmt.Errorf("stand-in range %s is full; widen it in Settings", rng)
			}
		}
	}
	return changed, nil
}

// learn records that the AirPlay device behind standIn currently answers from devIP, and
// (re)applies the address and NAT rules if that's new.
func (m *standInMgr) learn(standIn, devIP string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.maps[standIn] == devIP {
		return
	}
	m.maps[standIn] = devIP
	if err := m.applyLocked(); err != nil {
		log.Printf("[standin] apply: %v", err)
		return
	}
	m.saveLocked()
	log.Printf("[standin] %s -> %s", standIn, devIP)
	m.h.events.add("", "Stand-in %s now forwards to %s", standIn, devIP)
}

// sync drops mappings for stand-ins that are no longer in use (device removed, paused, or
// AirPlay switched off) and re-applies.
func (m *standInMgr) sync(active map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for s := range m.maps {
		if !active[s] {
			delete(m.maps, s)
			changed = true
		}
	}
	if changed {
		if err := m.applyLocked(); err != nil {
			log.Printf("[standin] apply: %v", err)
		}
		m.saveLocked()
	}
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// applyLocked makes the kernel match m.maps: stand-in addresses on the LAN interface and one
// nftables table with the NAT rules. Everything it creates is owned by this table / these
// addresses, so it can always be rebuilt from scratch.
func (m *standInMgr) applyLocked() error {
	h := m.h
	if !m.ready {
		for _, kv := range [][2]string{{"net/ipv4/ip_forward", "1"}, {"net/ipv4/conf/all/send_redirects", "0"},
			{"net/ipv4/conf/" + h.cfg.Interface + "/send_redirects", "0"}} {
			if err := os.WriteFile("/proc/sys/"+kv[0], []byte(kv[1]), 0o644); err != nil {
				return fmt.Errorf("sysctl %s: %w (the hub needs NET_ADMIN)", kv[0], err)
			}
		}
		m.ready = true
	}
	// Addresses: add ours, remove stale ones (only /32s inside the configured range).
	pool, _ := parseRange(h.cfg.StandInRange)
	inPool := map[string]bool{}
	for _, ip := range pool {
		inPool[ip.String()] = true
	}
	have := map[string]bool{}
	if ifi, err := net.InterfaceByName(h.cfg.Interface); err == nil {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				if ones, _ := n.Mask.Size(); ones == 32 && inPool[n.IP.String()] {
					have[n.IP.String()] = true
				}
			}
		}
	}
	for s := range have {
		if _, ok := m.maps[s]; !ok {
			run("ip", "addr", "del", s+"/32", "dev", h.cfg.Interface)
		}
	}
	for s := range m.maps {
		if !have[s] {
			if err := run("ip", "addr", "add", s+"/32", "dev", h.cfg.Interface); err != nil {
				return err
			}
			// Tell the LAN (and the Core's ARP cache) at once.
			run("arping", "-U", "-c", "1", "-I", h.cfg.Interface, s)
		}
	}
	// NAT rules.
	if len(m.maps) > 0 && len(h.cores) == 0 {
		return fmt.Errorf("no Roon Core configured")
	}
	core := ""
	if len(h.cores) > 0 {
		core = h.cores[0].String()
	}
	hub := h.lanIP.String()
	var keys []string
	for s := range m.maps {
		keys = append(keys, s)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\ntable ip %s {\n", nftTable, nftTable, nftTable)
	b.WriteString("  chain pre { type nat hook prerouting priority dstnat; policy accept;\n")
	for _, s := range keys {
		d := m.maps[s]
		fmt.Fprintf(&b, "    ip daddr %s dnat to %s\n", s, d)
		// Connections the speaker opens to "the sender" (it sees the hub) go to the Core.
		fmt.Fprintf(&b, "    ip saddr %s ip daddr %s tcp dport != { 22, %s } dnat to %s\n", d, hub, portOf(h.cfg.WebListen), core)
		fmt.Fprintf(&b, "    ip saddr %s ip daddr %s udp dport != { %s } dnat to %s\n", d, hub, portOf(h.cfg.TunnelListen), core)
	}
	b.WriteString("  }\n  chain post { type nat hook postrouting priority srcnat; policy accept;\n")
	for _, s := range keys {
		d := m.maps[s]
		fmt.Fprintf(&b, "    ip daddr %s ct status dnat snat to %s\n", d, hub)
		fmt.Fprintf(&b, "    ip saddr %s ip daddr %s ct status dnat snat to %s\n", d, core, s)
	}
	// Forward only what these rules translate; the hub is not a general router.
	b.WriteString("  }\n  chain forwarding { type filter hook forward priority filter; policy drop;\n")
	b.WriteString("    ct state established,related accept\n    ct status dnat accept\n  }\n}\n")
	if len(keys) == 0 {
		b.Reset()
		fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\n", nftTable, nftTable)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cleanup removes every stand-in address and the NAT table (stand-ins turned off, or
// `roon-site-bridge standin-clear` before uninstalling).
func (m *standInMgr) cleanup() {
	m.mu.Lock()
	defer m.mu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(m.statePath()); err == nil {
		json.Unmarshal(b, &saved)
	}
	for s := range saved { // addresses from a run with another range, too
		run("ip", "addr", "del", s+"/32", "dev", m.h.cfg.Interface)
	}
	m.maps = map[string]string{}
	m.applyLocked()
	os.Remove(m.statePath())
}
