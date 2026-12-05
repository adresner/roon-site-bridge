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
