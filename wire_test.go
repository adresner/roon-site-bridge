package main

import (
	"bytes"
	"log"
	"net"
	"os/exec"
	"strings"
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
	time.Sleep(120 * time.Millisecond)
	if d.dup(ip, 1, []byte("x")) {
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

func TestAgentInstallTemplateRenders(t *testing.T) {
	var b bytes.Buffer
	err := installTmpl.Execute(&b, map[string]string{
		"Site": "Office", "SitePath": "Office", "Hub": "http://10.1.0.20:8080", "Token": "deadbeef",
		"AgentIP": "10.2.0.14", "Arch": "arm64", "Unit": serviceUnit,
		"Version": version, "ReleaseBase": releaseBase,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, want := range []string{"systemctl", "Installed files:", "$SERVICE_FILE"} {
		if !bytes.Contains([]byte(s), []byte(want)) {
			t.Fatalf("rendered agent installer missing %q", want)
		}
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rendered agent installer failed sh -n: %v\n%s", err, out)
	}
}

func TestResolveWebListen(t *testing.T) {
	cases := []struct {
		base, env, want string
		wantErr         bool
	}{
		{"", "", ":8080", false},
		{":9000", "", ":9000", false},
		{"", "8090", ":8090", false},
		{":8080", "8090", ":8090", false},
		{"10.1.0.20:8080", "8090", "10.1.0.20:8090", false},
		{"off", "8090", ":8090", false},
		{":8080", ":8090", ":8090", false},
		{":8080", "127.0.0.1:8090", "127.0.0.1:8090", false},
		{":8080", "off", "off", false},
		{":8080", "0", "", true},
		{":8080", "70000", "", true},
		{":8080", "abc", "", true},
		{":8080", ":abc", "", true},
	}
	for _, tc := range cases {
		got, err := resolveWebListen(tc.base, tc.env)
		if tc.wantErr {
			if err == nil {
				t.Errorf("resolveWebListen(%q, %q) = %q, want error", tc.base, tc.env, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("resolveWebListen(%q, %q) = (%q, %v), want (%q, nil)", tc.base, tc.env, got, err, tc.want)
		}
	}
}

func TestLoadConfigWebPortEnv(t *testing.T) {
	raw := []byte(`{"role":"hub","core_ips":["10.1.0.15"],"web_listen":":8080"}`)
	t.Setenv(webPortEnv, "8091")
	cfg, err := LoadConfigBytes(raw, "test.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebListen != ":8091" {
		t.Fatalf("got WebListen=%q, want :8091", cfg.WebListen)
	}
	t.Setenv(webPortEnv, "notaport")
	if _, err := LoadConfigBytes(raw, "test.json"); err == nil {
		t.Fatal("expected error for invalid RSB_WEB_PORT")
	}
}

func TestAgentObservability(t *testing.T) {
	var logs bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(origOut) })

	key := bytes.Repeat([]byte{9}, 32)
	start := time.Now().Add(-35 * time.Second)
	a := &Agent{
		cfg:     &Config{Site: "Office"},
		key:     key,
		hub:     &net.UDPAddr{IP: net.IPv4(192, 168, 22, 249), Port: 9005},
		started: start,
		eps:     map[string]*epState{},
	}

	// 1. Valid packet arriving from asymmetric VPN IP (100.64.0.2 instead of 192.168.22.249):
	// should log an actionable hub_address warning once, then rate-limit.
	now := time.Now()
	validPkt := Encode(key, &Msg{Type: TypeConfig, Time: now, Payload: []byte(`{"endpoints":[]}`)})
	wrongSrc := &net.UDPAddr{IP: net.IPv4(100, 64, 0, 2), Port: 9005}
	a.handleTunnelPacket(wrongSrc, validPkt, now)
	a.handleTunnelPacket(wrongSrc, validPkt, now.Add(5*time.Second)) // rate-limited
	got := logs.String()
	if !strings.Contains(got, "ignoring valid hub packet from 100.64.0.2 (configured hub is 192.168.22.249)") ||
		!strings.Contains(got, "Set hub_address to 100.64.0.2") {
		t.Fatalf("unexpected mismatch log: %q", got)
	}
	if strings.Count(got, "ignoring valid hub packet") != 1 {
		t.Fatalf("expected rate-limited single log, got %q", got)
	}
	if !a.lastHubRx.IsZero() {
		t.Fatal("mismatched source packet must not update lastHubRx")
	}

	// After 30s rate-limit window, an unauthenticated packet from another IP logs a generic warning.
	logs.Reset()
	a.handleTunnelPacket(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 9), Port: 9005}, []byte("garbage"), now.Add(31*time.Second))
	if !strings.Contains(logs.String(), "ignoring packet from unexpected source 10.0.0.9") {
		t.Fatalf("expected generic unexpected source log, got %q", logs.String())
	}

	// 2. checkHubReplyTimeout must trigger when lastHubRx is zero after >=30s since startup.
	if warn, _, never := a.checkHubReplyTimeout(start.Add(20 * time.Second)); warn || !never {
		t.Fatalf("unexpected warn at 20s: warn=%v never=%v", warn, never)
	}
	if warn, _, never := a.checkHubReplyTimeout(start.Add(35 * time.Second)); !warn || !never {
		t.Fatalf("expected initial timeout warn at 35s: warn=%v never=%v", warn, never)
	}
	// Must not repeat while still unheard.
	if warn, _, _ := a.checkHubReplyTimeout(start.Add(45 * time.Second)); warn {
		t.Fatal("expected single warning until hub replies")
	}
	// Once a valid packet from the configured hub arrives, timeout resets.
	a.handleTunnelPacket(&net.UDPAddr{IP: net.IPv4(192, 168, 22, 249), Port: 9005}, validPkt, start.Add(50*time.Second))
	if a.lastHubRx.IsZero() || a.noReplyWarned {
		t.Fatal("valid hub packet should record lastHubRx and clear noReplyWarned")
	}
	if warn, _, never := a.checkHubReplyTimeout(start.Add(70 * time.Second)); warn || never {
		t.Fatalf("unexpected warn 20s after reply: warn=%v never=%v", warn, never)
	}
	if warn, _, never := a.checkHubReplyTimeout(start.Add(85 * time.Second)); !warn || never {
		t.Fatalf("expected post-reply timeout warn at 35s: warn=%v never=%v", warn, never)
	}
}
