// Roon Site Bridge: share selected Roon endpoints between sites with one Core,
// without broadcasting anything onto remote LANs.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "0.3.0"

func usage() {
	fmt.Fprintf(os.Stderr, `roon-site-bridge %s

usage:
  roon-site-bridge [-config FILE]     run as hub or agent (role comes from the config)
  roon-site-bridge genkey             print a new random site key
  roon-site-bridge status [ADDR]      show hub status (default 127.0.0.1:8099)
  roon-site-bridge passwd [-config FILE] [-random]
                                      set the web admin password (reads it from stdin,
                                      or -random prints a new one)
  roon-site-bridge version
`, version)
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "genkey":
			k := make([]byte, 32)
			rand.Read(k)
			fmt.Println(hex.EncodeToString(k))
			return
		case "version", "-version", "--version":
			fmt.Println(version)
			return
		case "status":
			addr := "127.0.0.1:8099"
			if len(os.Args) > 2 {
				addr = os.Args[2]
			}
			os.Exit(printStatus(addr))
		case "passwd":
			os.Exit(passwd(os.Args[2:]))
		case "help", "-h", "--help":
			usage()
			return
		}
	}
	cfgPath := flag.String("config", "/opt/roon-site-bridge/config.json", "config file")
	flag.Usage = usage
	flag.Parse()

	log.SetFlags(0) // journald adds timestamps
	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	switch cfg.Role {
	case "hub":
		h, err := NewHub(cfg, *cfgPath)
		if err != nil {
			log.Fatalf("hub: %v", err)
		}
		go h.Run()
	case "agent":
		a, err := NewAgent(cfg)
		if err != nil {
			log.Fatalf("agent: %v", err)
		}
		go a.Run()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("stopping")
}

func printStatus(addr string) int {
	c := http.Client{Timeout: 3 * time.Second}
	r, err := c.Get("http://" + addr + "/status")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hub not reachable:", err)
		return 1
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var st struct {
		Version   string   `json:"version"`
		Uptime    int      `json:"uptime_sec"`
		Cores     []string `json:"cores"`
		Delivery  string   `json:"core_delivery"`
		Delivered uint64   `json:"delivered_to_core"`
		Sites     []struct {
			Name     string  `json:"name"`
			Agent    string  `json:"agent_addr"`
			Online   bool    `json:"online"`
			Last     float64 `json:"last_heartbeat_sec"`
			Out      uint64  `json:"core_discovery_sent"`
			In       uint64  `json:"endpoint_packets_received"`
			Rejected uint64  `json:"rejected_packets"`
			Agent2   struct {
				Endpoints []epReport   `json:"endpoints"`
				NotShare  []candReport `json:"not_shared"`
			} `json:"agent"`
		} `json:"sites"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		os.Stdout.Write(b)
		return 0
	}
	fmt.Printf("hub %s  up %s  cores %v  delivery=%s  delivered-to-core=%d\n",
		st.Version, time.Duration(st.Uptime)*time.Second, st.Cores, st.Delivery, st.Delivered)
	for _, s := range st.Sites {
		state := "OFFLINE"
		if s.Online {
			state = fmt.Sprintf("online (heartbeat %.0fs ago)", s.Last)
		}
		fmt.Printf("\n  site %-8s %-22s %s\n", s.Name, s.Agent, state)
		fmt.Printf("    core->site %d   site->core %d   rejected %d\n", s.Out, s.In, s.Rejected)
		for _, e := range s.Agent2.Endpoints {
			ip, seen := strings.Join(e.IPs, ","), "never"
			if ip == "" {
				ip = "(not found)"
			}
			if e.LastSeenSec >= 0 {
				seen = fmt.Sprintf("%ds ago", e.LastSeenSec)
			}
			fmt.Printf("    shared  %-18s %s  %-15s %v  last heard %s\n", e.Name, e.MAC, ip, e.Protocols, seen)
		}
		for _, c := range s.Agent2.NotShare {
			mac := c.MAC
			if mac == "" {
				mac = "(mac unknown)    "
			}
			fmt.Printf("    seen    %-18s %s  %-15s %d pkts, %ds ago  (not shared)\n", c.Kind, mac, c.IP, c.Packets, c.AgoSec)
		}
	}
	return 0
}

func passwd(args []string) int {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	path := fs.String("config", "/opt/roon-site-bridge/config.json", "hub config file")
	random := fs.Bool("random", false, "generate a random password and print it")
	fs.Parse(args)
	if c, err := LoadConfig(*path); err != nil || c.Role != "hub" {
		fmt.Fprintln(os.Stderr, "passwd: needs a valid hub config:", *path, err)
		return 1
	}
	var pw string
	if *random {
		pw = randomPassword()
	} else {
		fmt.Fprint(os.Stderr, "New admin password (at least 8 characters): ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		pw = strings.TrimRight(line, "\r\n")
		if len(pw) < 8 {
			fmt.Fprintln(os.Stderr, "\npasswd: too short")
			return 1
		}
	}
	h, err := hashPassword(pw)
	if err == nil {
		err = updateConfigFile(*path, "admin_password_hash", h)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "passwd:", err)
		return 1
	}
	if *random {
		fmt.Println(pw)
	}
	fmt.Fprintln(os.Stderr, "admin password saved (takes effect immediately, no restart needed)")
	return 0
}
