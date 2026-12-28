package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	defaultWebPort = "8080"
	webPortEnv     = "RSB_WEB_PORT"
)

// resolveWebListen applies an optional RSB_WEB_PORT override (e.g. "9090", ":9090",
// "10.1.0.20:9090", or "off") on top of base (from config.json), defaulting to ":8080".
func resolveWebListen(base, env string) (string, error) {
	w := strings.TrimSpace(base)
	if w == "" {
		w = ":" + defaultWebPort
	}
	v := strings.TrimSpace(env)
	if v == "" {
		return w, nil
	}
	if strings.EqualFold(v, "off") {
		return "off", nil
	}
	if strings.Contains(v, ":") {
		host, port, err := net.SplitHostPort(v)
		if err != nil {
			return "", fmt.Errorf("%s=%q: must be a port (e.g. 8080) or host:port", webPortEnv, v)
		}
		if err := checkTCPPort(port); err != nil {
			return "", fmt.Errorf("%s=%q: %w", webPortEnv, v, err)
		}
		return net.JoinHostPort(host, port), nil
	}
	if err := checkTCPPort(v); err != nil {
		return "", fmt.Errorf("%s=%q: %w", webPortEnv, v, err)
	}
	if host, _, err := net.SplitHostPort(w); err == nil && host != "" {
		return net.JoinHostPort(host, v), nil
	}
	return ":" + v, nil
}

func checkTCPPort(s string) error {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port must be 1-65535")
	}
	return nil
}

// Endpoint is a device at a remote site that is allowed to talk to the Core.
// Devices are identified by MAC so DHCP address changes don't break the allow-list.
type Endpoint struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Protocols []string `json:"protocols"`          // "raat" (Roon Ready, Roon apps), "sonos", "airplay"
	Paused    bool     `json:"paused,omitempty"`   // kept in the list but not shared (not sent to the agent)
	StandIn   string   `json:"stand_in,omitempty"` // AirPlay: address on the hub's LAN that stands in for this device
}

func (e Endpoint) Has(proto string) bool {
	for _, p := range e.Protocols {
		if p == proto {
			return true
		}
	}
	return false
}

// Site is a remote location running an agent (hub config only).
type Site struct {
	Name      string     `json:"name"`
	Agent     string     `json:"agent"` // agent tunnel address, host:port
	Key       string     `json:"key"`   // 64 hex chars (32 bytes), shared with that agent
	Endpoints []Endpoint `json:"endpoints"`
}

type Config struct {
	Role         string `json:"role"`          // "hub" or "agent"
	Interface    string `json:"interface"`     // LAN interface, e.g. eth0
	TunnelListen string `json:"tunnel_listen"` // e.g. ":9005"
	Debug        bool   `json:"debug"`

	// hub
	CoreIPs         []string          `json:"core_ips"`
	CoreDelivery    string            `json:"core_delivery"` // "unicast" (default) or "broadcast"
	StatusListen    string            `json:"status_listen"` // default 127.0.0.1:8099
	WebListen       string            `json:"web_listen"`    // web admin, default :8080 ("off" disables)
	HubAddress      string            `json:"hub_address"`   // address agents use to reach the hub (default: hub LAN IP)
	StandInRange    string            `json:"standin_range"`
	RoonTokens      map[string]string `json:"roon_tokens,omitempty"`
	AgentAutoUpdate *bool             `json:"agent_auto_update,omitempty"` // default true: agents update themselves from the hub // Roon extension approval, per Core id (written by the hub) // spare hub-LAN addresses for remote AirPlay devices, e.g. 10.1.0.240-10.1.0.249
	Sites           []Site            `json:"sites"`
	// admin_password_hash is read straight from the file at login (see passwd), not kept here.

	// agent
	Site string `json:"site"`
	Hub  string `json:"hub"` // hub tunnel address, host:port
	Key  string `json:"key"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadConfigBytes(b, path)
}

func LoadConfigBytes(b []byte, path string) (*Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Interface == "" {
		c.Interface = "eth0"
	}
	if c.TunnelListen == "" {
		c.TunnelListen = ":9005"
	}
	switch c.Role {
	case "hub":
		if c.CoreDelivery == "" {
			c.CoreDelivery = "unicast"
		}
		if c.CoreDelivery != "unicast" && c.CoreDelivery != "broadcast" {
			return nil, fmt.Errorf("core_delivery must be unicast or broadcast")
		}
		if c.StatusListen == "" {
			c.StatusListen = "127.0.0.1:8099"
		}
		var err error
		if c.WebListen, err = resolveWebListen(c.WebListen, os.Getenv(webPortEnv)); err != nil {
			return nil, err
		}
		if c.StandInRange != "" {
			if _, err := parseRange(c.StandInRange); err != nil {
				return nil, err
			}
		}
		if len(c.CoreIPs) == 0 {
			return nil, fmt.Errorf("hub needs core_ips")
		}
		for _, ip := range c.CoreIPs {
			if net.ParseIP(ip).To4() == nil {
				return nil, fmt.Errorf("bad core ip %q", ip)
			}
		}
		for i := range c.Sites {
			s := &c.Sites[i]
			if _, err := parseKey(s.Key); err != nil {
				return nil, fmt.Errorf("site %s: %w", s.Name, err)
			}
			if _, err := net.ResolveUDPAddr("udp4", s.Agent); err != nil {
				return nil, fmt.Errorf("site %s agent: %w", s.Name, err)
			}
			for j := range s.Endpoints {
				m, err := normMAC(s.Endpoints[j].MAC)
				if err != nil {
					return nil, fmt.Errorf("site %s endpoint %s: %w", s.Name, s.Endpoints[j].Name, err)
				}
				s.Endpoints[j].MAC = m
				for _, p := range s.Endpoints[j].Protocols {
					if !validProto(p) {
						return nil, fmt.Errorf("site %s endpoint %s: unknown protocol %q (use raat, sonos or airplay)", s.Name, s.Endpoints[j].Name, p)
					}
				}
			}
		}
	case "agent":
		if c.Site == "" || c.Hub == "" {
			return nil, fmt.Errorf("agent needs site and hub")
		}
		if _, err := parseKey(c.Key); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("role must be hub or agent")
	}
	return &c, nil
}

func parseKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("key must be 64 hex characters (run: roon-site-bridge genkey)")
	}
	return k, nil
}

func normMAC(s string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("bad mac %q", s)
	}
	return hw.String(), nil
}
