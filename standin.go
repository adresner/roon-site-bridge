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
