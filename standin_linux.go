//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
)

const nftTable = "rsb_standin"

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
