package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// Tunnel wire format (UDP between hub and agents):
//
//	[0:4]   magic "RSB1"
//	[4]     message type
//	[5:13]  send time, unix nanoseconds (big endian)
//	[13]    protocol (1 = RAAT/SOOD, 2 = SSDP/Sonos, 3 = mDNS/AirPlay)
//	[14:18] original source IPv4
//	[18:20] original source port
//	[20:22] original destination port
//	[22:n-16] payload (the original discovery datagram, or JSON for control messages)
//	[n-16:n]  HMAC-SHA256(key, bytes[0:n-16]) truncated to 16 bytes
const (
	wireMagic = "RSB1"
	hdrLen    = 22
	tagLen    = 16
	maxSkew   = 120 * time.Second

	TypeDiscovery = 1 // hub -> agent: datagram from the Core, deliver to allowed endpoints
	TypeReply     = 2 // agent -> hub: datagram from an allowed endpoint, deliver to the Core
	TypeConfig    = 3 // hub -> agent: allow-list (JSON)
	TypeHeartbeat = 4 // agent -> hub: status (JSON)

	ProtoRAAT = 1
	ProtoSSDP = 2
	ProtoMDNS = 3
)

// protoDef describes a discovery protocol the bridge can carry.
type protoDef struct {
	ID    byte
	Name  string // name used in config "protocols"
	Port  int
	Group net.IP // multicast group the discovery traffic uses
	// GroupQuery: the agent re-asks the Core's question to the group on its LAN from a
	// private socket and forwards only allowed devices' answers to the Core's source port.
	// (Sonos ignores directly-addressed searches; mDNS answers a non-5353 port by unicast.)
	GroupQuery bool
	// AskFromPort: the agent re-asks the Core's question to the group from its shared
	// listener (source port = protocol port), so devices answer with normal multicast
	// announcements, which the listener forwards for allowed devices to the Core's
	// protocol port. Roon reads AirPlay mDNS on 5353, not on its query port.
	AskFromPort bool
}

var protocols = []protoDef{
	{ID: ProtoRAAT, Name: "raat", Port: 9003, Group: net.IPv4(239, 255, 90, 90).To4()},                      // Roon Ready / SOOD
	{ID: ProtoSSDP, Name: "sonos", Port: 1900, Group: net.IPv4(239, 255, 255, 250).To4(), GroupQuery: true}, // Sonos via SSDP
	{ID: ProtoMDNS, Name: "airplay", Port: 5353, Group: net.IPv4(224, 0, 0, 251).To4(), AskFromPort: true},  // AirPlay via mDNS
}

func protoByID(id byte) *protoDef {
	for i := range protocols {
		if protocols[i].ID == id {
			return &protocols[i]
		}
	}
	return nil
}

func validProto(name string) bool {
	for _, p := range protocols {
		if p.Name == name {
			return true
		}
	}
	return false
}

var (
	errShort = errors.New("short or foreign packet")
	errAuth  = errors.New("bad authentication tag")
	errStale = errors.New("timestamp outside allowed skew (check clocks/NTP)")
)

type Msg struct {
	Type    byte
	Time    time.Time
	Proto   byte
	SrcIP   net.IP
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

func Encode(key []byte, m *Msg) []byte {
	b := make([]byte, hdrLen, hdrLen+len(m.Payload)+tagLen)
	copy(b, wireMagic)
	b[4] = m.Type
	t := m.Time
	if t.IsZero() {
		t = time.Now()
	}
	binary.BigEndian.PutUint64(b[5:13], uint64(t.UnixNano()))
	b[13] = m.Proto
	if ip4 := m.SrcIP.To4(); ip4 != nil {
		copy(b[14:18], ip4)
	}
	binary.BigEndian.PutUint16(b[18:20], m.SrcPort)
	binary.BigEndian.PutUint16(b[20:22], m.DstPort)
	b = append(b, m.Payload...)
	h := hmac.New(sha256.New, key)
	h.Write(b)
	return append(b, h.Sum(nil)[:tagLen]...)
}

func Decode(key []byte, b []byte, now time.Time) (*Msg, error) {
	if len(b) < hdrLen+tagLen || string(b[:4]) != wireMagic {
		return nil, errShort
	}
	body := b[:len(b)-tagLen]
	h := hmac.New(sha256.New, key)
	h.Write(body)
	if !hmac.Equal(h.Sum(nil)[:tagLen], b[len(b)-tagLen:]) {
		return nil, errAuth
	}
	t := time.Unix(0, int64(binary.BigEndian.Uint64(b[5:13])))
	if d := now.Sub(t); d > maxSkew || d < -maxSkew {
		return nil, errStale
	}
	return &Msg{
		Type:    b[4],
		Time:    t,
		Proto:   b[13],
		SrcIP:   net.IPv4(b[14], b[15], b[16], b[17]).To4(),
		SrcPort: binary.BigEndian.Uint16(b[18:20]),
		DstPort: binary.BigEndian.Uint16(b[20:22]),
		Payload: append([]byte(nil), body[hdrLen:]...),
	}, nil
}
