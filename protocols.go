package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

// Per-protocol packet rules. The bridge never parses more than it needs to decide
// "forward or not"; payloads are otherwise passed through untouched.

// fromCore filters (and for mDNS, cleans) a discovery packet the Core sent on the hub LAN.
// It returns nil if the packet must not leave the Core's site.
func fromCore(p *protoDef, pkt []byte) []byte {
	switch p.ID {
	case ProtoSSDP:
		// Only the Core's searches; its own NOTIFY adverts stay home.
		if !bytes.HasPrefix(pkt, []byte("M-SEARCH")) {
			return nil
		}
	case ProtoMDNS:
		// Only questions. Strip any known-answer records so no record about a Core-site
		// device is ever sent to another site.
		q, err := mdnsQuestionsOnly(pkt)
		if err != nil {
			return nil
		}
		return q
	}
	return pkt
}

// passiveForward reports whether an unsolicited packet from an allowed device (heard on the
// shared listener, not as an answer to a Core query) is passed to the Core.
func passiveForward(p *protoDef, pkt []byte) bool {
	switch p.ID {
	case ProtoMDNS:
		// AirPlay is query/answer only: the Core asks every ~30 s and gets the answers
		// through the agent's per-query socket.
		return false
	}
	return true
}

// candidateInfo says whether a packet from a device that isn't shared (for this protocol)
// is worth listing in "seen, not shared", and the names it announces, if any.
func candidateInfo(p *protoDef, pkt []byte) (kind string, names []string, ok bool) {
	switch p.ID {
	case ProtoRAAT:
		return "Roon", nil, true
	case ProtoSSDP:
		if bytes.Contains(bytes.ToLower(pkt), []byte("sonos")) {
			return "Sonos", nil, true
		}
	case ProtoMDNS:
		if len(pkt) < 12 || pkt[2]&0x80 == 0 { // responses only
			return "", nil, false
		}
		n := airplayNames(pkt)
		if len(n) > 0 {
			return "AirPlay", n, true
		}
	}
	return "", nil, false
}

// kindProto maps a candidate kind (as shown in the UI) to the protocol that shares it.
func kindProto(kind string) string {
	switch kind {
	case "Sonos":
		return "sonos"
	case "AirPlay":
		return "airplay"
	}
	return "raat"
}

// --- minimal DNS parsing for mDNS ---

var errDNS = errors.New("malformed dns packet")

// dnsName reads a (possibly compressed) name at off. It returns the name and the offset just
// past the name in the original position.
func dnsName(b []byte, off int) (string, int, error) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(b) {
			return "", 0, errDNS
		}
		l := int(b[off])
		switch {
		case l == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(b) || jumps > 20 {
				return "", 0, errDNS
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3FFF)
			jumps++
		case l&0xC0 != 0:
			return "", 0, errDNS
		default:
			if off+1+l > len(b) {
				return "", 0, errDNS
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

// mdnsQuestionsOnly returns a copy of a query with only its question section.
func mdnsQuestionsOnly(b []byte) ([]byte, error) {
	if len(b) < 12 || b[2]&0x80 != 0 { // too short, or a response
		return nil, errDNS
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	if qd == 0 {
		return nil, errDNS
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(b, off)
		if err != nil || n+4 > len(b) {
			return nil, errDNS
		}
		off = n + 4
	}
	out := append([]byte(nil), b[:off]...)
	binary.BigEndian.PutUint16(out[6:], 0)  // answers
	binary.BigEndian.PutUint16(out[8:], 0)  // authority
	binary.BigEndian.PutUint16(out[10:], 0) // additional
	return out, nil
}

// airplayNames lists the AirPlay instance names announced in an mDNS response.
func airplayNames(b []byte) []string {
	if len(b) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	rr := int(binary.BigEndian.Uint16(b[6:])) + int(binary.BigEndian.Uint16(b[8:])) + int(binary.BigEndian.Uint16(b[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(b, off)
		if err != nil {
			return nil
		}
		off = n + 4
	}
	seen := map[string]bool{}
	var names []string
	for i := 0; i < rr && off < len(b); i++ {
		owner, n, err := dnsName(b, off)
		if err != nil || n+10 > len(b) {
			break
		}
		typ := binary.BigEndian.Uint16(b[n:])
		rdlen := int(binary.BigEndian.Uint16(b[n+8:]))
		rd := n + 10
		if rd+rdlen > len(b) {
			break
		}
		lo := strings.ToLower(owner)
		if typ == 12 && (strings.HasSuffix(lo, "_airplay._tcp.local") || strings.HasSuffix(lo, "_raop._tcp.local")) {
			if inst, _, err := dnsName(b, rd); err == nil {
				name := inst
				if i := strings.Index(name, "._"); i > 0 {
					name = name[:i]
				}
				if i := strings.Index(name, "@"); i >= 0 && strings.HasSuffix(lo, "_raop._tcp.local") {
					name = name[i+1:] // RAOP names are "MACADDR@Name"
				}
				if name != "" && !seen[name] {
					seen[name] = true
					names = append(names, name)
				}
			}
		}
		off = rd + rdlen
	}
	return names
}
