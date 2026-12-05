package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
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

func TestRewriteToStandIn(t *testing.T) {
	f, err := os.Open("testdata/mdns-sonos-answers.hex")
	if err != nil {
		t.Skip("no samples")
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		b, _ := hex.DecodeString(parts[len(parts)-1])
		var devIP net.IP
		for _, ip := range []string{"10.3.0.56", "10.3.0.92"} {
			if bytes.Contains(b, net.ParseIP(ip).To4()) {
				devIP = net.ParseIP(ip).To4()
			}
		}
		if devIP == nil {
			continue
		}
		si := net.ParseIP("10.1.0.240").To4()
		out := mdnsRewrite(b, devIP, si)
		if out == nil || hasType(t, out, 28) {
			t.Fatal("rewrite failed or AAAA left")
		}
		if bytes.Contains(out, devIP) || !bytes.Contains(out, si) {
			t.Fatalf("A record not rewritten to stand-in")
		}
		if strings.Join(airplayNames(b), "|") != strings.Join(airplayNames(out), "|") {
			t.Fatal("names changed")
		}
	}
}

func TestParseRangeAndAssign(t *testing.T) {
	if _, err := parseRange("10.1.0.249-10.1.0.240"); err == nil {
		t.Fatal("reversed range accepted")
	}
	sites := []Site{{Name: "A", Endpoints: []Endpoint{
		{Name: "x", MAC: "aa:aa:aa:aa:aa:01", Protocols: []string{"airplay"}},
		{Name: "y", MAC: "aa:aa:aa:aa:aa:02", Protocols: []string{"raat"}},
		{Name: "z", MAC: "aa:aa:aa:aa:aa:03", Protocols: []string{"sonos", "airplay"}, StandIn: "10.1.0.240"},
	}}}
	changed, err := assignStandIns(sites, "10.1.0.240-10.1.0.241")
	if err != nil || !changed || sites[0].Endpoints[0].StandIn != "10.1.0.241" || sites[0].Endpoints[1].StandIn != "" {
		t.Fatalf("assign: %v %v %+v", changed, err, sites[0].Endpoints)
	}
	sites[0].Endpoints = append(sites[0].Endpoints, Endpoint{Name: "w", MAC: "aa:aa:aa:aa:aa:04", Protocols: []string{"airplay"}})
	if _, err := assignStandIns(sites, "10.1.0.240-10.1.0.241"); err == nil {
		t.Fatal("full range not reported")
	}
}

func TestMooRoundTrip(t *testing.T) {
	b := mooEncode("MOO/1 REQUEST com.roonlabs.registry:1/info", 7, map[string]any{"a": 1})
	m, err := mooParse(b)
	if err != nil || m.Verb != "REQUEST" || m.Service != "com.roonlabs.registry:1" || m.Name != "info" || m.ReqID != 7 || string(m.Body) != `{"a":1}` {
		t.Fatalf("%+v %v", m, err)
	}
	m, err = mooParse([]byte("MOO/1 CONTINUE Registered\nRequest-Id: 1\n\n"))
	if err != nil || m.Verb != "CONTINUE" || m.Name != "Registered" || m.Body != nil {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := mooParse([]byte("MOO/1 COMPLETE Success\n\n")); err == nil {
		t.Fatal("missing Request-Id accepted")
	}
}

func TestMatchRemote(t *testing.T) {
	names := map[string]string{"holo red": "Office", "dining room sonos": "Cabin", "living room arc": "Cabin", "iphone": "Office"}
	for dev, want := range map[string]string{"Holo Audio Red ()": "Office", "Dining Room Sonos (Sonos Five)": "Cabin",
		"Living Room Arc (Arc)": "Cabin", "Sonos Arc": "", "KEF LSX II": "", "Eversolo T8": ""} {
		got, _ := matchRemote(names, dev)
		if got != want {
			t.Errorf("%q: got %q want %q", dev, got, want)
		}
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"0.7.0", "0.7.1", true}, {"0.7.1", "0.7.1", false}, {"0.8.0", "0.7.1", false}, {"0.9.9", "0.10.0", true}, {"1.0", "0.99.9", false}} {
		if versionLess(c.a, c.b) != c.less {
			t.Errorf("%s < %s should be %v", c.a, c.b, c.less)
		}
	}
}
