package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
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
		// Responses (answers and announcements) only, never the device's own questions.
		return len(pkt) >= 12 && pkt[2]&0x80 != 0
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

// mdnsStripAAAA rebuilds an mDNS response without AAAA records. Remote sites are reached over
// an IPv4 VPN; a device's IPv6 addresses (often public ones from its ISP) are unreachable from
// the Core's site, and Roon may try them first and stall. Names are written uncompressed, so
// removing records can't break compression pointers. Returns the packet unchanged if it has
// no AAAA record, or nil if it can't be parsed.
func mdnsStripAAAA(b []byte) []byte { return mdnsRewrite(b, nil, nil) }

// mdnsRewrite is mdnsStripAAAA plus, when from/to are set, A records for `from` rewritten to
// `to` and any other A records dropped, so the Core sees exactly one address: the stand-in.
func mdnsRewrite(b []byte, from, to net.IP) []byte {
	if len(b) < 12 {
		return nil
	}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}
	type rr struct {
		name           string
		typ, class     uint16
		ttl            uint32
		rdata          []byte
		question, keep bool
	}
	var recs [4][]rr
	off, any := 12, false
	for sec := 0; sec < 4; sec++ {
		for i := 0; i < counts[sec]; i++ {
			name, n, err := dnsName(b, off)
			if err != nil {
				return nil
			}
			if sec == 0 {
				if n+4 > len(b) {
					return nil
				}
				recs[0] = append(recs[0], rr{name: name, typ: binary.BigEndian.Uint16(b[n:]), class: binary.BigEndian.Uint16(b[n+2:]), question: true, keep: true})
				off = n + 4
				continue
			}
			if n+10 > len(b) {
				return nil
			}
			r := rr{name: name, typ: binary.BigEndian.Uint16(b[n:]), class: binary.BigEndian.Uint16(b[n+2:]),
				ttl: binary.BigEndian.Uint32(b[n+4:]), keep: true}
			rdlen := int(binary.BigEndian.Uint16(b[n+8:]))
			rd := n + 10
			if rd+rdlen > len(b) {
				return nil
			}
			// Expand names inside rdata so the record stays valid without the original packet.
			switch r.typ {
			case 12, 5, 39: // PTR, CNAME, DNAME
				t, _, err := dnsName(b, rd)
				if err != nil {
					return nil
				}
				r.rdata = encName(t)
			case 33: // SRV: priority, weight, port, target
				if rdlen < 7 {
					return nil
				}
				t, _, err := dnsName(b, rd+6)
				if err != nil {
					return nil
				}
				r.rdata = append(append([]byte(nil), b[rd:rd+6]...), encName(t)...)
			case 47: // NSEC: next domain name + type bitmaps
				t, e, err := dnsName(b, rd)
				if err != nil || e > rd+rdlen {
					return nil
				}
				r.rdata = append(encName(t), b[e:rd+rdlen]...)
			default:
				r.rdata = append([]byte(nil), b[rd:rd+rdlen]...)
			}
			if r.typ == 28 { // AAAA
				r.keep, any = false, true
			}
			if r.typ == 1 && to != nil { // A
				if len(r.rdata) == 4 && net.IP(r.rdata).Equal(from) {
					r.rdata = append([]byte(nil), to.To4()...)
				} else {
					r.keep = false
				}
				any = true
			}
			recs[sec] = append(recs[sec], r)
			off = rd + rdlen
		}
	}
	if !any {
		return b
	}
	out := append([]byte(nil), b[:12]...)
	for sec := 0; sec < 4; sec++ {
		kept := 0
		for _, r := range recs[sec] {
			if !r.keep {
				continue
			}
			kept++
			out = append(out, encName(r.name)...)
			out = binary.BigEndian.AppendUint16(out, r.typ)
			out = binary.BigEndian.AppendUint16(out, r.class)
			if r.question {
				continue
			}
			out = binary.BigEndian.AppendUint32(out, r.ttl)
			out = binary.BigEndian.AppendUint16(out, uint16(len(r.rdata)))
			out = append(out, r.rdata...)
		}
		binary.BigEndian.PutUint16(out[4+2*sec:], uint16(kept))
	}
	return out
}

func encName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		if l == "" {
			continue
		}
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}
