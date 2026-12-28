//go:build darwin

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// macOS PF anchor under com.apple/* (referenced by default in /etc/pf.conf) so we never
// touch or flush the system's main PF ruleset.
const pfAnchor = "com.apple/rsb_standin"

func (m *standInMgr) pfTokenPath() string {
	return filepath.Join(filepath.Dir(m.h.cfgPath), "standin-pf-token")
}

func (m *standInMgr) enablePFLocked() error {
	if b, err := os.ReadFile(m.pfTokenPath()); err == nil && strings.TrimSpace(string(b)) != "" {
		return nil
	}
	out, err := exec.Command("/sbin/pfctl", "-E").CombinedOutput()
	if err != nil {
		return fmt.Errorf("pfctl -E: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if tok := parsePFToken(string(out)); tok != "" {
		os.WriteFile(m.pfTokenPath(), []byte(tok+"\n"), 0o600)
	}
	return nil
}

func (m *standInMgr) disablePFLocked() {
	b, err := os.ReadFile(m.pfTokenPath())
	if err != nil {
		return
	}
	if tok := strings.TrimSpace(string(b)); tok != "" {
		run("/sbin/pfctl", "-X", tok)
	}
	os.Remove(m.pfTokenPath())
}

func parsePFToken(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "Token" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func isNumericPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n <= 65535
}

// buildPFRules renders the macOS PF anchor rules implementing stand-in NAT for m.maps.
// Rule order follows pf.conf(5): nat rules, then rdr rules, then filter (pass) rules.
func buildPFRules(iface, hub, core, webPort, tunPort string, maps map[string]string) string {
	var keys []string
	for s := range maps {
		keys = append(keys, s)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	var b strings.Builder
	// 1. Outbound SNAT (nat)
	for i, s := range keys {
		d := maps[s]
		fmt.Fprintf(&b, "nat on !lo0 inet from any to %s tagged RSB_FWD -> %s\n", d, hub)
		fmt.Fprintf(&b, "nat on %s inet from %s to %s tagged RSB_REV_%d -> %s\n", iface, d, core, i, s)
	}
	// 2. Inbound DNAT (rdr)
	tcpExcl := "22"
	if isNumericPort(webPort) && webPort != "22" {
		tcpExcl = "{ 22, " + webPort + " }"
	}
	for i, s := range keys {
		d := maps[s]
		fmt.Fprintf(&b, "rdr on %s inet from any to %s tag RSB_FWD -> %s\n", iface, s, d)
		// Connections the speaker opens to "the sender" (it sees the hub) go to the Core.
		fmt.Fprintf(&b, "no rdr inet proto tcp from %s to %s port %s\n", d, hub, tcpExcl)
		fmt.Fprintf(&b, "rdr inet proto tcp from %s to %s tag RSB_REV_%d -> %s\n", d, hub, i, core)
		if isNumericPort(tunPort) {
			fmt.Fprintf(&b, "no rdr inet proto udp from %s to %s port %s\n", d, hub, tunPort)
		}
		fmt.Fprintf(&b, "rdr inet proto udp from %s to %s tag RSB_REV_%d -> %s\n", d, hub, i, core)
	}
	// 3. Filter rules for translated traffic
	b.WriteString("pass quick inet tagged RSB_FWD keep state\n")
	for i := range keys {
		fmt.Fprintf(&b, "pass quick inet tagged RSB_REV_%d keep state\n", i)
	}
	return b.String()
}

// applyLocked makes macOS match m.maps: /32 alias addresses on the LAN interface and PF
// NAT/RDR rules in the com.apple/rsb_standin anchor.
func (m *standInMgr) applyLocked() error {
	h := m.h
	if !m.ready {
		for _, kv := range []string{"net.inet.ip.forwarding=1", "net.inet.ip.redirect=0"} {
			if err := run("/usr/sbin/sysctl", "-w", kv); err != nil {
				return fmt.Errorf("sysctl %s: %w (the hub needs root)", kv, err)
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
			run("/sbin/ifconfig", h.cfg.Interface, "-alias", s)
		}
	}
	for s := range m.maps {
		if !have[s] {
			if err := run("/sbin/ifconfig", h.cfg.Interface, "inet", s, "netmask", "255.255.255.255", "alias"); err != nil {
				return err
			}
		}
	}
	if len(m.maps) == 0 {
		run("/sbin/pfctl", "-a", pfAnchor, "-F", "all")
		return nil
	}
	if len(h.cores) == 0 {
		return fmt.Errorf("no Roon Core configured")
	}
	if err := m.enablePFLocked(); err != nil {
		return err
	}
	rules := buildPFRules(h.cfg.Interface, h.lanIP.String(), h.cores[0].String(),
		portOf(h.cfg.WebListen), portOf(h.cfg.TunnelListen), m.maps)
	cmd := exec.Command("/sbin/pfctl", "-a", pfAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cleanup removes every stand-in address, flushes the PF anchor, and releases our PF reference.
func (m *standInMgr) cleanup() {
	m.mu.Lock()
	defer m.mu.Unlock()
	saved := map[string]string{}
	if b, err := os.ReadFile(m.statePath()); err == nil {
		json.Unmarshal(b, &saved)
	}
	for s := range saved { // addresses from a run with another range, too
		run("/sbin/ifconfig", m.h.cfg.Interface, "-alias", s)
	}
	m.maps = map[string]string{}
	m.applyLocked()
	m.disablePFLocked()
	os.Remove(m.statePath())
}
