//go:build darwin

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const soReusePort = syscall.SO_REUSEPORT

func defaultIfaceName() string { return "en0" }

func configureLogFlags() { log.SetFlags(log.LstdFlags) } // launchd logs to a file without timestamps

func initStartHint(cfgPath string, ip net.IP, webListen string) string {
	if strings.EqualFold(webListen, "off") {
		return fmt.Sprintf("\nWrote %s.\nStart the hub (sudo launchctl bootstrap system /Library/LaunchDaemons/com.roon-site-bridge.plist).\n", cfgPath)
	}
	return fmt.Sprintf("\nWrote %s.\nStart the hub (sudo launchctl bootstrap system /Library/LaunchDaemons/com.roon-site-bridge.plist), then open http://%s\n", cfgPath, displayAddr(webListen, ip))
}

func selfExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

// defaultRouteIface queries macOS's routing table for the IPv4 default route interface.
func defaultRouteIface() string {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return defaultIfaceName()
	}
	if iface := parseDarwinDefaultRoute(string(out)); iface != "" {
		return iface
	}
	return defaultIfaceName()
}

func parseDarwinDefaultRoute(out string) string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.TrimSpace(k) == "interface" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// rawSender sends UDP datagrams with an arbitrary (spoofed) source address.
// Needs root. Used only by the hub, only on its own LAN.
type rawSender struct {
	fd  int
	mtu int
}

func newRawSender(mtu int) (*rawSender, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw socket (needs root): %w", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &rawSender{fd: fd, mtu: mtu}, nil
}

// darwinRawPacket converts an IPv4 packet's ip_len and ip_off fields from network byte order
// to host byte order as required by Darwin's IP_HDRINCL raw socket output path (see ip(4)).
func darwinRawPacket(pkt []byte) []byte {
	out := append([]byte(nil), pkt...)
	if len(out) >= 20 {
		ipLen := binary.BigEndian.Uint16(out[2:4])
		ipOff := binary.BigEndian.Uint16(out[6:8])
		binary.NativeEndian.PutUint16(out[2:4], ipLen)
		binary.NativeEndian.PutUint16(out[6:8], ipOff)
	}
	return out
}

func (r *rawSender) send(src net.IP, sport uint16, dst net.IP, dport uint16, payload []byte) error {
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], dst.To4())
	for _, f := range fragmentIPv4(buildIPv4UDP(src, sport, dst, dport, payload), r.mtu) {
		if err := syscall.Sendto(r.fd, darwinRawPacket(f), 0, &sa); err != nil {
			return err
		}
	}
	return nil
}

// readARP returns complete entries from the macOS neighbor table for one interface.
func readARP(dev string) ([]arpEntry, error) {
	out, err := exec.Command("/usr/sbin/arp", "-an", "-i", dev).Output()
	if err != nil {
		return nil, err
	}
	return parseDarwinARP(string(out), dev), nil
}

// parseDarwinARP parses `arp -an` lines such as:
//
//	? (192.168.1.8) at b6:c1:8f:73:b:d4 on en0 ifscope [ethernet]
//
// macOS omits leading zeroes in MAC octets, so each octet is zero-padded to 2 hex digits.
func parseDarwinARP(out, dev string) []arpEntry {
	var res []arpEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		l := strings.IndexByte(line, '(')
		r := strings.IndexByte(line, ')')
		if l < 0 || r <= l+1 {
			continue
		}
		ip := net.ParseIP(line[l+1 : r]).To4()
		if ip == nil || ip.IsMulticast() {
			continue
		}
		rest := strings.Fields(line[r+1:])
		// Expect: at <mac> on <dev> ...
		var macRaw, iface string
		for i := 0; i+1 < len(rest); i++ {
			switch rest[i] {
			case "at":
				macRaw = rest[i+1]
			case "on":
				iface = rest[i+1]
			}
		}
		if dev != "" && iface != dev {
			continue
		}
		mac, ok := padDarwinMAC(macRaw)
		if !ok || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		res = append(res, arpEntry{IP: ip, MAC: mac})
	}
	return res
}

func padDarwinMAC(s string) (string, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 6 {
		return "", false
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		} else if len(p) != 2 {
			return "", false
		}
	}
	hw, err := net.ParseMAC(strings.Join(parts, ":"))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

// l2Sender sends an IP packet in an Ethernet frame addressed to one MAC via macOS BPF (/dev/bpf*).
// Used to hand the Core a multicast-addressed packet (e.g. an mDNS announcement to 224.0.0.251)
// that only the Core receives: the frame is unicast, so no other device on the LAN sees it.
type l2Sender struct {
	mu     sync.Mutex
	fd     int
	srcMAC net.HardwareAddr
	mtu    int
}

func newL2Sender(iface string) (*l2Sender, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interface %s has no 6-byte Ethernet MAC address", iface)
	}
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	if err := syscall.SetBpfInterface(fd, iface); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bpf bind %s: %w", iface, err)
	}
	if err := syscall.SetBpfHeadercmpl(fd, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bpf headercmpl: %w", err)
	}
	mtu := ifi.MTU
	if mtu < 68 {
		mtu = 1500
	}
	return &l2Sender{fd: fd, srcMAC: append(net.HardwareAddr(nil), ifi.HardwareAddr...), mtu: mtu}, nil
}

func openBPF() (int, error) {
	var lastErr error
	for i := 0; i < 256; i++ {
		fd, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDWR, 0)
		if err == nil {
			return fd, nil
		}
		lastErr = err
		if errors.Is(err, syscall.EBUSY) {
			continue
		}
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return -1, fmt.Errorf("bpf open (needs root): %w", err)
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
	}
	return -1, fmt.Errorf("no available /dev/bpf device: %w", lastErr)
}

func buildEthernetIPv4(dstMAC, srcMAC net.HardwareAddr, ipv4 []byte) []byte {
	frame := make([]byte, 14+len(ipv4))
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], srcMAC)
	frame[12], frame[13] = 0x08, 0x00 // EtherType IPv4
	copy(frame[14:], ipv4)
	return frame
}

func (l *l2Sender) send(dstMAC net.HardwareAddr, src net.IP, sport uint16, dst net.IP, dport uint16, payload []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range fragmentIPv4(buildIPv4UDP(src, sport, dst, dport, payload), l.mtu) {
		frame := buildEthernetIPv4(dstMAC, l.srcMAC, f)
		if _, err := syscall.Write(l.fd, frame); err != nil {
			return err
		}
	}
	return nil
}
