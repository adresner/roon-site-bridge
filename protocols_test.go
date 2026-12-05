package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func qname(n string) []byte {
	var b []byte
	for _, p := range strings.Split(n, ".") {
		b = append(b, byte(len(p)))
		b = append(b, p...)
	}
	return append(b, 0)
}

func TestMDNSQuestionsOnly(t *testing.T) {
	// One PTR question plus one known-answer record (which must be stripped).
	q := []byte{0x12, 0x34, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0}
	q = append(q, qname("_raop._tcp.local")...)
	q = append(q, 0, 12, 0, 1)
	q = append(q, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 3, 1, 'x', 0) // known answer
	out, err := mdnsQuestionsOnly(q)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(out[6:]) != 0 || len(out) != 12+len(qname("_raop._tcp.local"))+4 {
		t.Fatalf("known answer not stripped: %x", out)
	}
	if out[0] != 0x12 || out[1] != 0x34 {
		t.Fatal("query id must be kept (legacy unicast answers echo it)")
	}
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	if _, err := mdnsQuestionsOnly(resp); err == nil {
		t.Fatal("a response must not pass as a Core query")
	}
	if _, err := mdnsQuestionsOnly(q[:15]); err == nil {
		t.Fatal("truncated packet accepted")
	}
	loop := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12}
	if _, err := mdnsQuestionsOnly(loop); err == nil {
		t.Fatal("pointer loop accepted")
	}
}

func TestAirplayNamesRealSonos(t *testing.T) {
	f, err := os.Open("testdata/mdns-sonos-answers.hex")
	if err != nil {
		t.Skip("no samples")
	}
	defer f.Close()
	all := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		b, err := hex.DecodeString(strings.TrimSpace(sc.Text()))
		if err != nil {
			t.Fatal(err)
		}
		kind, names, ok := candidateInfo(protoByID(ProtoMDNS), b)
		if !ok || kind != "AirPlay" {
			t.Fatalf("Sonos AirPlay answer not recognized")
		}
		for _, n := range names {
			all[n] = true
		}
	}
	t.Logf("names: %v", all)
	if len(all) == 0 {
		t.Fatal("no names parsed")
	}
	for n := range all {
		if strings.Contains(n, "@") || strings.Contains(n, "._") {
			t.Fatalf("name not cleaned: %q", n)
		}
	}
}

func TestFromCore(t *testing.T) {
	ssdp := protoByID(ProtoSSDP)
	if fromCore(ssdp, []byte("NOTIFY * HTTP/1.1\r\n")) != nil || fromCore(ssdp, []byte("M-SEARCH * HTTP/1.1\r\n")) == nil {
		t.Fatal("ssdp filter wrong")
	}
	if fromCore(protoByID(ProtoRAAT), []byte("SOOD")) == nil {
		t.Fatal("raat must pass")
	}
}

// Real Cabin Sonos answers carry AAAA records; after stripping, the packet must still parse,
// keep the same AirPlay names, A records and SRV ports, and contain no AAAA.
func TestStripAAAA(t *testing.T) {
	f, err := os.Open("testdata/mdns-sonos-answers.hex")
	if err != nil {
		t.Skip("no samples")
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	stripped := 0
	for sc.Scan() {
		b, _ := hex.DecodeString(strings.TrimSpace(sc.Text()))
		out := mdnsStripAAAA(b)
		if out == nil {
			t.Fatal("parse failed")
		}
		if hasType(t, out, 28) {
			t.Fatal("AAAA left in")
		}
		if !hasType(t, out, 1) || !hasType(t, out, 33) {
			t.Fatal("A or SRV lost")
		}
		if a, b2 := airplayNames(b), airplayNames(out); strings.Join(a, "|") != strings.Join(b2, "|") {
			t.Fatalf("names changed: %v -> %v", a, b2)
		}
		if len(out) != len(b) {
			stripped++
		}
	}
	if stripped == 0 {
		t.Fatal("samples had no AAAA? expected some")
	}
}

// hasType walks every record of a packet (verifying it parses) and reports whether one has typ.
func hasType(t *testing.T, b []byte, typ uint16) bool {
	t.Helper()
	off, found := 12, false
	qd := int(binary.BigEndian.Uint16(b[4:]))
	rr := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(b, off)
		if err != nil {
			t.Fatal(err)
		}
		off = n + 4
	}
	for i := 0; i < rr; i++ {
		_, n, err := dnsName(b, off)
		if err != nil || n+10 > len(b) {
			t.Fatalf("record %d unparsable", i)
		}
		if binary.BigEndian.Uint16(b[n:]) == typ {
			found = true
		}
		off = n + 10 + int(binary.BigEndian.Uint16(b[n+8:]))
	}
	if off != len(b) {
		t.Fatalf("trailing bytes: %d of %d", off, len(b))
	}
	return found
}

func TestSOODRoundTrip(t *testing.T) {
	b := soodEncode('R', [][2]string{{"name", "roon-server"}, {"service_id", roonCoreServiceID}})
	typ, p, ok := soodDecode(b)
	if !ok || typ != 'R' || p["name"] != "roon-server" || p["service_id"] != roonCoreServiceID {
		t.Fatalf("got %c %v %v", typ, p, ok)
	}
	if _, _, ok := soodDecode(b[:len(b)-3]); ok {
		t.Fatal("truncated accepted")
	}
}
