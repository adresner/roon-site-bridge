//go:build darwin

package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestParseDarwinARP(t *testing.T) {
	sample := `
? (192.168.1.1) at 20:20:51:7e:43:c1 on en0 ifscope [ethernet]
? (192.168.1.8) at b6:c1:8f:73:b:d4 on en0 ifscope [ethernet]
? (192.168.1.9) at 0:a:b:c:d:e on en0 ifscope [ethernet]
? (192.168.1.10) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.3.1) at da:9b:d0:54:e0:2 on bridge101 ifscope [bridge]
`
	ents := parseDarwinARP(sample, "en0")
	if len(ents) != 3 {
		t.Fatalf("got %d entries (%+v), want 3", len(ents), ents)
	}
	want := []struct {
		ip, mac string
	}{
		{"192.168.1.1", "20:20:51:7e:43:c1"},
		{"192.168.1.8", "b6:c1:8f:73:0b:d4"},
		{"192.168.1.9", "00:0a:0b:0c:0d:0e"},
	}
	for i, w := range want {
		if ents[i].IP.String() != w.ip || ents[i].MAC != w.mac {
			t.Errorf("entry %d: got %s %s, want %s %s", i, ents[i].IP, ents[i].MAC, w.ip, w.mac)
		}
	}
}

func TestParseDarwinDefaultRoute(t *testing.T) {
	sample := `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDarwinDefaultRoute(sample); got != "en0" {
		t.Fatalf("got %q, want en0", got)
	}
	if got := parseDarwinDefaultRoute("no route"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestDarwinRawPacketHostOrder(t *testing.T) {
	payload := bytes.Repeat([]byte("abcd"), 400) // > 1500 to test fragmentation offset too
	pkt := buildIPv4UDP(net.IPv4(10, 2, 0, 121), 38162, net.IPv4(10, 1, 0, 15), 9003, payload)
	frags := fragmentIPv4(pkt, 1500)
	if len(frags) < 2 {
		t.Fatalf("expected >=2 fragments, got %d", len(frags))
	}
	for i, f := range frags {
		wantLen := binary.BigEndian.Uint16(f[2:4])
		wantOff := binary.BigEndian.Uint16(f[6:8])
		raw := darwinRawPacket(f)
		if got := binary.NativeEndian.Uint16(raw[2:4]); got != wantLen {
			t.Fatalf("frag %d: native ip_len %d != %d", i, got, wantLen)
		}
		if got := binary.NativeEndian.Uint16(raw[6:8]); got != wantOff {
			t.Fatalf("frag %d: native ip_off %#x != %#x", i, got, wantOff)
		}
		if !bytes.Equal(raw[12:], f[12:]) {
			t.Fatalf("frag %d: addresses/payload altered", i)
		}
		// Original slice must remain untouched (big-endian for BPF/L2).
		if binary.BigEndian.Uint16(f[2:4]) != wantLen {
			t.Fatalf("frag %d: mutated original slice", i)
		}
	}
}

func TestBuildEthernetIPv4(t *testing.T) {
	dst, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	src, _ := net.ParseMAC("11:22:33:44:55:66")
	ipv4 := buildIPv4UDP(net.IPv4(10, 1, 0, 20), 5353, net.IPv4(224, 0, 0, 251), 5353, []byte("mdns"))
	frame := buildEthernetIPv4(dst, src, ipv4)
	if len(frame) != 14+len(ipv4) {
		t.Fatalf("frame len %d != %d", len(frame), 14+len(ipv4))
	}
	if !bytes.Equal(frame[0:6], dst) || !bytes.Equal(frame[6:12], src) {
		t.Fatal("MAC headers wrong")
	}
	if frame[12] != 0x08 || frame[13] != 0x00 {
		t.Fatalf("ethertype %x%x != 0800", frame[12], frame[13])
	}
	if !bytes.Equal(frame[14:], ipv4) {
		t.Fatal("ipv4 payload mismatch")
	}
}

func TestDarwinLiveSocketsAndRoute(t *testing.T) {
	iface := defaultRouteIface()
	if iface == "" {
		t.Fatal("defaultRouteIface returned empty")
	}
	ip, _, err := ifaceIPv4(iface)
	if err != nil {
		t.Skipf("default interface %s has no IPv4: %v", iface, err)
	}
	// Verify shared multicast bind works alongside mDNSResponder on port 5353
	// and falls back cleanly if another process holds 0.0.0.0:port (e.g. SSDP :1900).
	for _, p := range protocols {
		c, err := listenShared(p.Port, p.Group)
		if err != nil {
			t.Fatalf("listenShared(%d, %s) failed: %v", p.Port, p.Group, err)
		}
		if err := joinGroup(c, p.Group, ip); err != nil {
			c.Close()
			t.Fatalf("joinGroup(%s) failed: %v", p.Group, err)
		}
		if err := multicastOut(c, ip); err != nil {
			c.Close()
			t.Fatalf("multicastOut(%s) failed: %v", p.Name, err)
		}
		c.Close()
	}
	if _, err := readARP(iface); err != nil {
		t.Fatalf("readARP(%s) failed: %v", iface, err)
	}
}
