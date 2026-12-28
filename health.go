package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Health checks shown on the dashboard. Each finding says what is wrong and what to do.

type finding struct {
	Level string // "bad" (broken) or "warn" (likely to bite) or "info"
	Site  string
	Text  string
	Fix   string
}

func (h *Hub) checks() []finding {
	var out []finding
	for _, c := range h.cores {
		if !h.lanNet.Contains(c) {
			out = append(out, finding{"bad", "", fmt.Sprintf("Roon Core %s is not on the hub's network (%s).", c, h.lanNet),
				"The hub must run on the same network as the Core: it hands discovery to the Core directly. Fix the Core IP in Settings, or move the hub."})
		}
		if c.Equal(h.lanIP) && strictLoopbackRPFilter() {
			out = append(out, finding{"bad", "", fmt.Sprintf("Hub and Roon Core share this host (%s), and Linux rp_filter=1 drops locally delivered discovery packets.", c),
				"Set loose/off rp_filter on this host: sudo sysctl -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.lo.rp_filter=0"})
		}
	}
	if h.cfg.StandInRange == "" {
		for _, s := range h.sites {
			for _, e := range s.endpoints() {
				if e.Has("airplay") && !e.Paused {
					out = append(out, finding{"bad", s.cfg.Name, fmt.Sprintf("%s: %s is shared as AirPlay, but no stand-in range is set.", s.cfg.Name, e.Name),
						"Roon will list it but play silence. Set spare addresses under Settings → Stand-in addresses."})
				}
			}
		}
	}
	if len(h.sites) == 0 {
		out = append(out, finding{"info", "", "No remote sites yet.", "Add one under Sites, then run the install command on a Linux box at that site."})
	}
	nets := map[string]*net.IPNet{"the hub": h.lanNet}
	for _, s := range h.sites {
		s.mu.Lock()
		rep, online, last, skew, rej := s.report, s.online, s.lastHB, s.skew, s.rejected.Load()
		s.mu.Unlock()
		name := s.cfg.Name
		switch {
		case last.IsZero():
			out = append(out, finding{"bad", name, name + ": the agent has never connected.",
				"Install it: Sites → " + name + " → Install / update agent. Check the agent address and that UDP " + portOf(h.cfg.TunnelListen) + " is allowed over the VPN."})
		case !online:
			out = append(out, finding{"bad", name, fmt.Sprintf("%s: agent offline (last heard %s).", name, fmtAgo(int(time.Since(last).Seconds()))),
				"Check that the agent box is on and the VPN is up: systemctl status roon-site-bridge on the agent."})
		}
		if rej > 0 && !online {
			out = append(out, finding{"bad", name, fmt.Sprintf("%s: %d packets failed authentication.", name, rej),
				"The agent's key doesn't match. Re-run the install command for this site."})
		}
		if online && rep.Version != "" && versionLess(rep.Version, minAgentVersion) {
			out = append(out, finding{"warn", name, fmt.Sprintf("%s: agent is v%s; this hub needs at least v%s.", name, rep.Version, minAgentVersion),
				"Update it: Sites → " + name + " → Install / update agent (the same command updates)."})
		}
		if online && (skew > 30*time.Second || skew < -30*time.Second) {
			out = append(out, finding{"warn", name, fmt.Sprintf("%s: agent clock is off by %s.", name, skew.Round(time.Second)),
				"Packets are rejected beyond 2 minutes. Enable NTP on the agent (timedatectl set-ntp true)."})
		}
		if online && strings.Contains(rep.Update, "failed") {
			out = append(out, finding{"warn", name, name + ": agent " + rep.Update + ".", "It retries every 20 minutes. Or update it by hand: Sites → " + name + " → install command."})
		}
		if _, n, err := net.ParseCIDR(rep.LanNet); err == nil {
			for other, on := range nets {
				if on.Contains(n.IP) || n.Contains(on.IP) {
					out = append(out, finding{"bad", name, fmt.Sprintf("%s's network %s overlaps %s's (%s).", name, n, other, on),
						"Sites must use different subnets to be routed over a VPN. Renumber one of the networks."})
				}
			}
			nets[name] = n
		}
	}
	return out
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return addr
}

// minAgentVersion is the oldest agent this hub works fully with. Bump it only when agent
// behaviour changes (not for hub-only releases), so the "update" warning means something.
const minAgentVersion = "0.9.0"

// versionLess compares dotted versions numerically ("0.10.0" > "0.9.3").
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
