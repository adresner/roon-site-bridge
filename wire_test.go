package main

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestWireRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	in := &Msg{Type: TypeReply, Proto: ProtoRAAT, SrcIP: net.IPv4(10, 2, 0, 121), SrcPort: 38162, DstPort: 9003, Payload: []byte("SOOD\x02Q...")}
	b := Encode(key, in)
	out, err := Decode(key, b, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != in.Type || !out.SrcIP.Equal(in.SrcIP) || out.SrcPort != in.SrcPort || out.DstPort != in.DstPort || !bytes.Equal(out.Payload, in.Payload) {
		t.Fatalf("mismatch: %+v", out)
	}
}

func TestWireRejects(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	b := Encode(key, &Msg{Type: TypeHeartbeat, Payload: []byte("{}")})
	if _, err := Decode(bytes.Repeat([]byte{8}, 32), b, time.Now()); err != errAuth {
		t.Fatalf("wrong key: got %v", err)
	}
	b[25] ^= 1
	if _, err := Decode(key, b, time.Now()); err != errAuth {
		t.Fatalf("tampered: got %v", err)
	}
	old := Encode(key, &Msg{Type: TypeHeartbeat, Time: time.Now().Add(-10 * time.Minute)})
	if _, err := Decode(key, old, time.Now()); err != errStale {
		t.Fatalf("stale: got %v", err)
	}
	if _, err := Decode(key, []byte("hello"), time.Now()); err != errShort {
		t.Fatalf("short: got %v", err)
	}
}

func TestUDPChecksum(t *testing.T) {
	p := buildIPv4UDP(net.IPv4(10, 2, 0, 121), 38162, net.IPv4(10, 1, 0, 15), 9003, []byte("abc"))
	if checksum(p[:20]) != 0 {
		t.Fatal("ip header checksum invalid")
	}
	u := p[20:]
	ps := append([]byte{10, 2, 0, 121, 10, 1, 0, 15, 0, 17, 0, byte(len(u))}, u...)
	if checksum(ps) != 0 {
		t.Fatal("udp checksum invalid")
	}
}

func TestDedup(t *testing.T) {
	d := newDedup(100 * time.Millisecond)
	ip := net.IPv4(1, 2, 3, 4)
	if d.dup(ip, 1, []byte("x")) || !d.dup(ip, 1, []byte("x")) || d.dup(ip, 2, []byte("x")) {
		t.Fatal("dedup logic")
	}
	if d.has(ip, 3, []byte("y")) {
		t.Fatal("unexpected has")
	}
	d.mark(ip, 3, []byte("y"))
	if !d.has(ip, 3, []byte("y")) {
		t.Fatal("expected has after mark")
	}
	time.Sleep(120 * time.Millisecond)
	if d.dup(ip, 1, []byte("x")) || d.has(ip, 3, []byte("y")) {
		t.Fatal("dedup window")
	}
}

func TestPassword(t *testing.T) {
	h, err := hashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !checkPassword(h, "correct horse") || checkPassword(h, "wrong") || checkPassword("garbage", "x") {
		t.Fatal("password check wrong")
	}
}

func TestSumsList(t *testing.T) {
	sums := []byte("abc123  roon-site-bridge-linux-arm64.tar.gz\nDEF456 *roon-site-bridge-linux-armv7.tar.gz\n")
	if !sumsList(sums, "roon-site-bridge-linux-arm64.tar.gz", "ABC123") || !sumsList(sums, "roon-site-bridge-linux-armv7.tar.gz", "def456") {
		t.Fatal("expected matches")
	}
	if sumsList(sums, "roon-site-bridge-linux-arm64.tar.gz", "def456") || sumsList(sums, "roon-site-bridge-linux-amd64.tar.gz", "abc123") {
		t.Fatal("unexpected match")
	}
}

func TestFragmentIPv4(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 200) // 3200 bytes: a large mDNS answer
	pkt := buildIPv4UDP(net.IPv4(10, 3, 0, 56), 5353, net.IPv4(224, 0, 0, 251), 5353, payload)
	if f := fragmentIPv4(pkt, 1500); len(f) != 3 {
		t.Fatalf("got %d fragments, want 3", len(f))
	}
	var data []byte
	for i, f := range fragmentIPv4(pkt, 1500) {
		if len(f) > 1500 || checksum(f[:20]) != 0 || int(f[2])<<8|int(f[3]) != len(f) {
			t.Fatalf("fragment %d: bad size or header checksum", i)
		}
		if !bytes.Equal(f[4:6], pkt[4:6]) || !bytes.Equal(f[12:20], pkt[12:20]) {
			t.Fatalf("fragment %d: id or addresses differ", i)
		}
		flags := int(f[6])<<8 | int(f[7])
		if off := (flags & 0x1fff) * 8; off != len(data) {
			t.Fatalf("fragment %d: offset %d, want %d", i, off, len(data))
		}
		if more := flags&0x2000 != 0; more != (i < 2) {
			t.Fatalf("fragment %d: more-fragments flag %v", i, more)
		}
		data = append(data, f[20:]...)
	}
	if !bytes.Equal(data, pkt[20:]) {
		t.Fatal("reassembled data differs")
	}
	if f := fragmentIPv4(pkt[:100], 1500); len(f) != 1 || len(f[0]) != 100 {
		t.Fatal("small packet must pass unchanged")
	}
}

func TestAdvertiseIPConfigAndForward(t *testing.T) {
	keyHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	good := []byte(`{"role":"hub","core_ips":["192.168.22.249"],"sites":[{"name":"Remote","agent":"100.64.0.3:9005","key":"` + keyHex + `","endpoints":[{"name":"iPhone","mac":"b6:c1:8f:73:0b:d4","protocols":["raat"],"advertise_ip":"100.64.0.5"}]}]}`)
	cfg, err := LoadConfigBytes(good, "good.json")
	if err != nil {
		t.Fatalf("LoadConfigBytes good: %v", err)
	}
	if cfg.Sites[0].Endpoints[0].AdvertiseIP != "100.64.0.5" {
		t.Fatalf("got AdvertiseIP=%q", cfg.Sites[0].Endpoints[0].AdvertiseIP)
	}
	bad := []byte(`{"role":"hub","core_ips":["192.168.22.249"],"sites":[{"name":"Remote","agent":"100.64.0.3:9005","key":"` + keyHex + `","endpoints":[{"name":"iPhone","mac":"b6:c1:8f:73:0b:d4","protocols":["raat"],"advertise_ip":"not-an-ip"}]}]}`)
	if _, err := LoadConfigBytes(bad, "bad.json"); err == nil {
		t.Fatal("expected error for invalid advertise_ip")
	}

	// Verify Hub nameForIP / standInFor recognize AdvertiseIP.
	st := &siteState{cfg: Site{Name: "Remote", Endpoints: []Endpoint{
		{Name: "iPhone", MAC: "b6:c1:8f:73:0b:d4", Protocols: []string{"raat", "airplay"}, AdvertiseIP: "100.64.0.5", StandIn: "192.168.22.240"},
	}}}
	if got := st.nameForIP("100.64.0.5"); got != "iPhone" {
		t.Fatalf("nameForIP = %q, want iPhone", got)
	}
	if got := st.standInFor(net.IPv4(100, 64, 0, 5)); !got.Equal(net.IPv4(192, 168, 22, 240)) {
		t.Fatalf("standInFor = %v, want 192.168.22.240", got)
	}

	// Verify Agent.forward rewrites LAN SrcIP (192.168.1.8) -> AdvertiseIP (100.64.0.5).
	hubConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer hubConn.Close()
	agentConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.Close()
	key, _ := parseKey(keyHex)
	a := &Agent{
		cfg: &Config{Site: "Remote"},
		key: key,
		hub: hubConn.LocalAddr().(*net.UDPAddr),
		tun: agentConn,
		eps: map[string]*epState{},
	}
	ep := &epState{
		Endpoint: Endpoint{Name: "iPhone", MAC: "b6:c1:8f:73:0b:d4", Protocols: []string{"raat"}, AdvertiseIP: "100.64.0.5"},
		IPs:      []net.IP{net.IPv4(192, 168, 1, 8)},
		advIP:    net.IPv4(100, 64, 0, 5).To4(),
	}
	a.eps[ep.MAC] = ep
	a.rebuildIndexLocked()
	if !a.isConfiguredAdvIP(net.IPv4(100, 64, 0, 5)) || a.isConfiguredAdvIP(net.IPv4(100, 64, 0, 9)) {
		t.Fatal("isConfiguredAdvIP mismatch")
	}
	if a.byIP["100.64.0.5"] != ep || a.byIP["192.168.1.8"] != ep {
		t.Fatal("rebuildIndexLocked should index both LAN IP and AdvertiseIP")
	}
	a.forward(ep, protoByID(ProtoRAAT), net.IPv4(192, 168, 1, 8), 58987, 51234, []byte("SOOD\x02R"))
	hubConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1024)
	n, _, err := hubConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("hub recv: %v", err)
	}
	msg, err := Decode(key, buf[:n], time.Now())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !msg.SrcIP.Equal(net.IPv4(100, 64, 0, 5)) || msg.SrcPort != 58987 || msg.DstPort != 51234 {
		t.Fatalf("forwarded msg = %+v, want SrcIP=100.64.0.5 SrcPort=58987 DstPort=51234", msg)
	}
}
