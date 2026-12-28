package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// listenShared binds 0.0.0.0:port with SO_REUSEADDR+SO_REUSEPORT (so it can coexist
// with other discovery listeners) and SO_BROADCAST. If another local process bound
// 0.0.0.0:port without SO_REUSEPORT (common on macOS for SSDP :1900), it falls back
// to binding the protocol's multicast group address directly so discovery keeps working.
func listenShared(port int, group net.IP) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			for _, o := range []int{syscall.SO_REUSEADDR, soReusePort, syscall.SO_BROADCAST} {
				if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, o, 1); serr != nil {
					return
				}
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil && errors.Is(err, syscall.EADDRINUSE) && group != nil {
		if uc, err2 := listenMulticastGroup(port, group); err2 == nil {
			log.Printf("[net] 0.0.0.0:%d in use by another process; listening on multicast %s:%d", port, group.To4(), port)
			return uc, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// listenMulticastGroup binds a UDP socket directly to a multicast group IP + port.
// Go's net.ListenConfig rewrites multicast bind addresses to 0.0.0.0, which fails with
// EADDRINUSE on macOS if another process bound 0.0.0.0:port without SO_REUSEPORT.
func listenMulticastGroup(port int, group net.IP) (*net.UDPConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	for _, o := range []int{syscall.SO_REUSEADDR, soReusePort, syscall.SO_BROADCAST} {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, o, 1); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	var sa syscall.SockaddrInet4
	sa.Port = port
	copy(sa.Addr[:], group.To4())
	if err := syscall.Bind(fd, &sa); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("udp4-%s:%d", group.To4(), port))
	pc, err := net.FilePacketConn(f)
	f.Close() // FilePacketConn duplicates fd
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func joinGroup(c *net.UDPConn, group, ifaceIP net.IP) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		mreq := &syscall.IPMreq{}
		copy(mreq.Multiaddr[:], group.To4())
		copy(mreq.Interface[:], ifaceIP.To4())
		serr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
	})
	if err != nil {
		return err
	}
	return serr
}

// multicastOut makes multicast sent on c leave via ifaceIP and stay on the local link (TTL 1).
func multicastOut(c *net.UDPConn, ifaceIP net.IP) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		var ifa [4]byte
		copy(ifa[:], ifaceIP.To4())
		if serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ifa); serr != nil {
			return
		}
		if serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1); serr != nil {
			return
		}
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	})
	if err != nil {
		return err
	}
	return serr
}

// ifaceIPv4 returns the interface's first IPv4 address and subnet.
func ifaceIPv4(name string) (net.IP, *net.IPNet, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			ip := n.IP.To4()
			return ip, &net.IPNet{IP: ip.Mask(n.Mask), Mask: n.Mask}, nil // network address, e.g. 10.1.0.0/24
		}
	}
	return nil, nil, fmt.Errorf("%s has no IPv4 address", name)
}

func broadcastAddr(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	b := make(net.IP, 4)
	for i := range b {
		b[i] = ip[i] | ^n.Mask[len(n.Mask)-4+i]
	}
	return b
}

// fragmentIPv4 splits an IPv4 packet (20-byte header, as built by buildIPv4UDP) into fragments
// that fit mtu. Packets we hand-build bypass the kernel's own fragmentation, and some
// announcements (e.g. Sonos mDNS answers) are larger than one Ethernet frame. The receiver's
// kernel reassembles them as usual.
func fragmentIPv4(pkt []byte, mtu int) [][]byte {
	if mtu < 68 {
		mtu = 1500
	}
	if len(pkt) <= mtu {
		return [][]byte{pkt}
	}
	hdr, data := pkt[:20], pkt[20:]
	step := (mtu - 20) &^ 7 // fragment offsets are in 8-byte units
	var out [][]byte
	for off := 0; off < len(data); off += step {
		end := min(off+step, len(data))
		f := make([]byte, 20+end-off)
		copy(f, hdr)
		copy(f[20:], data[off:end])
		binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
		flags := uint16(off / 8)
		if end < len(data) {
			flags |= 0x2000 // more fragments
		}
		binary.BigEndian.PutUint16(f[6:8], flags)
		f[10], f[11] = 0, 0
		binary.BigEndian.PutUint16(f[10:12], checksum(f[:20]))
		out = append(out, f)
	}
	return out
}

func buildIPv4UDP(src net.IP, sport uint16, dst net.IP, dport uint16, payload []byte) []byte {
	s4, d4 := src.To4(), dst.To4()
	ulen := 8 + len(payload)
	b := make([]byte, 20+ulen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:6], uint16(rand.Uint32()))
	b[8] = 255 // TTL: what mDNS receivers expect for link-local traffic; harmless for the others
	b[9] = syscall.IPPROTO_UDP
	copy(b[12:16], s4)
	copy(b[16:20], d4)
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))

	u := b[20:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(ulen))
	copy(u[8:], payload)
	ps := make([]byte, 12+ulen)
	copy(ps[0:4], s4)
	copy(ps[4:8], d4)
	ps[9] = syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ps[10:12], uint16(ulen))
	copy(ps[12:], u)
	c := checksum(ps)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], c)
	return b
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// dedup drops identical datagrams (same source + payload) seen within a short window.
// Devices often send the same discovery packet to broadcast and multicast at once.
type dedup struct {
	mu     sync.Mutex
	seen   map[uint64]time.Time
	window time.Duration
}

func newDedup(w time.Duration) *dedup { return &dedup{seen: map[uint64]time.Time{}, window: w} }

func (d *dedup) dup(ip net.IP, port uint16, payload []byte) bool {
	h := fnv.New64a()
	h.Write(ip.To4())
	h.Write([]byte{byte(port >> 8), byte(port)})
	h.Write(payload)
	k := h.Sum64()
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.seen[k]; ok && now.Sub(t) < d.window {
		return true
	}
	d.seen[k] = now
	if len(d.seen) > 4096 {
		for k, t := range d.seen {
			if now.Sub(t) > d.window {
				delete(d.seen, k)
			}
		}
	}
	return false
}

type arpEntry struct {
	IP  net.IP
	MAC string
}

// sweep sends one tiny datagram to every host in the subnet (UDP discard port 9),
// which makes the kernel ARP for each address and fills the neighbor table.
// No privileges needed. Skipped for subnets larger than /22.
func sweep(n *net.IPNet) {
	ones, bits := n.Mask.Size()
	if bits-ones > 10 {
		return
	}
	base := binary.BigEndian.Uint32(n.IP.To4().Mask(n.Mask))
	count := uint32(1) << uint(bits-ones)
	for i := uint32(1); i < count-1; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+i)
		if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 9}); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
		if i%32 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// macOf looks up an IPv4 neighbor's MAC on dev, poking it once to fill the table if needed.
func macOf(dev string, ip net.IP) net.HardwareAddr {
	for try := 0; try < 2; try++ {
		if ents, err := readARP(dev); err == nil {
			for _, e := range ents {
				if e.IP.Equal(ip) {
					if hw, err := net.ParseMAC(e.MAC); err == nil {
						return hw
					}
				}
			}
		}
		if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 9}); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
		time.Sleep(300 * time.Millisecond)
	}
	return nil
}

func setBroadcast(fd int) { syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1) }
