package main

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestWireRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	in := &Msg{Type: TypeReply, Proto: ProtoRAAT, SrcIP: net.IPv4(192, 168, 1, 121), SrcPort: 38162, DstPort: 9003, Payload: []byte("SOOD\x02Q...")}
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
	p := buildIPv4UDP(net.IPv4(192, 168, 1, 121), 38162, net.IPv4(10, 0, 3, 15), 9003, []byte("abc"))
	if checksum(p[:20]) != 0 {
		t.Fatal("ip header checksum invalid")
	}
	u := p[20:]
	ps := append([]byte{192, 168, 1, 121, 10, 0, 3, 15, 0, 17, 0, byte(len(u))}, u...)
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
