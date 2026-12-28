//go:build linux

package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
)

// SO_REUSEPORT (Linux value; not exported by package syscall).
const soReusePort = 0xf

func defaultIfaceName() string { return "eth0" }

func configureLogFlags() { log.SetFlags(0) } // journald adds timestamps

func initStartHint(cfgPath string, ip net.IP, webListen string) string {
	if strings.EqualFold(webListen, "off") {
		return fmt.Sprintf("\nWrote %s.\nStart the hub (systemctl enable --now roon-site-bridge).\n", cfgPath)
	}
	return fmt.Sprintf("\nWrote %s.\nStart the hub (systemctl enable --now roon-site-bridge), then open http://%s\n", cfgPath, displayAddr(webListen, ip))
}

func selfExecutablePath() (string, error) {
	return "/proc/self/exe", nil
}

// defaultRouteIface reads the interface of the IPv4 default route from /proc/net/route.
func defaultRouteIface() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return defaultIfaceName()
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "00000000" {
			return f[0]
		}
	}
	return defaultIfaceName()
}

// rawSender sends UDP datagrams with an arbitrary (spoofed) source address.
// Needs root / CAP_NET_RAW. Used only by the hub, only on its own LAN.
type rawSender struct {
	fd  int
	mtu int
}

func newRawSender(mtu int) (*rawSender, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw socket (needs root/CAP_NET_RAW): %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &rawSender{fd: fd, mtu: mtu}, nil
}

func (r *rawSender) send(src net.IP, sport uint16, dst net.IP, dport uint16, payload []byte) error {
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], dst.To4())
	for _, f := range fragmentIPv4(buildIPv4UDP(src, sport, dst, dport, payload), r.mtu) {
		if err := syscall.Sendto(r.fd, f, 0, &sa); err != nil {
			return err
		}
	}
	return nil
}

// readARP returns complete entries from the kernel neighbor table for one interface.
func readARP(dev string) ([]arpEntry, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []arpEntry
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		// IP, HW type, Flags, HW address, Mask, Device
		if len(fl) < 6 || fl[5] != dev || fl[2] == "0x0" || fl[3] == "00:00:00:00:00:00" {
			continue
		}
		if ip := net.ParseIP(fl[0]).To4(); ip != nil {
			out = append(out, arpEntry{IP: ip, MAC: strings.ToLower(fl[3])})
		}
	}
	return out, sc.Err()
}

// l2Sender sends an IP packet in an Ethernet frame addressed to one MAC. Used to hand the
// Core a multicast-addressed packet (e.g. an mDNS announcement to 224.0.0.251) that only
// the Core receives: the frame is unicast, so no other device on the LAN sees it.
type l2Sender struct {
	fd      int
	ifindex int
	mtu     int
}

func newL2Sender(iface string) (*l2Sender, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("packet socket (needs root/CAP_NET_RAW): %w", err)
	}
	return &l2Sender{fd: fd, ifindex: ifi.Index, mtu: ifi.MTU}, nil
}

func (l *l2Sender) send(dstMAC net.HardwareAddr, src net.IP, sport uint16, dst net.IP, dport uint16, payload []byte) error {
	sa := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: l.ifindex, Halen: 6}
	copy(sa.Addr[:], dstMAC)
	for _, f := range fragmentIPv4(buildIPv4UDP(src, sport, dst, dport, payload), l.mtu) {
		if err := syscall.Sendto(l.fd, f, 0, sa); err != nil {
			return err
		}
	}
	return nil
}
