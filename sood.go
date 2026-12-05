package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"sort"
	"time"
)

// SOOD is Roon's discovery protocol: "SOOD" 0x02, then 'Q' (query) or 'R' (reply), then
// properties as [1-byte key length][key][2-byte BE value length][value].
const roonCoreServiceID = "00720724-5143-4a9b-abac-0e50cba674bb"

type coreInfo struct {
	IP, Name, Version, ID, HTTPPort string
}

func soodEncode(typ byte, props [][2]string) []byte {
	b := []byte{'S', 'O', 'O', 'D', 2, typ}
	for _, p := range props {
		b = append(b, byte(len(p[0])))
		b = append(b, p[0]...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(p[1])))
		b = append(b, p[1]...)
	}
	return b
}

func soodDecode(b []byte) (byte, map[string]string, bool) {
	if len(b) < 6 || !bytes.Equal(b[:5], []byte{'S', 'O', 'O', 'D', 2}) {
		return 0, nil, false
	}
	props := map[string]string{}
	i := 6
	for i < len(b) {
		kl := int(b[i])
		if i+1+kl+2 > len(b) {
			return 0, nil, false
		}
		k := string(b[i+1 : i+1+kl])
		i += 1 + kl
		vl := int(binary.BigEndian.Uint16(b[i:]))
		i += 2
		if vl == 0xFFFF { // null value
			continue
		}
		if i+vl > len(b) {
			return 0, nil, false
		}
		props[k] = string(b[i : i+vl])
		i += vl
	}
	return b[5], props, true
}

// detectCores asks the hub's LAN which Roon Cores are there, the way Roon apps do.
func detectCores(lanIP, bcast net.IP, wait time.Duration) ([]coreInfo, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: lanIP})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	multicastOut(c, lanIP)
	tid := make([]byte, 16)
	rand.Read(tid)
	q := soodEncode('Q', [][2]string{{"query_service_id", roonCoreServiceID}, {"_tid", hex.EncodeToString(tid)}})
	c.WriteToUDP(q, &net.UDPAddr{IP: net.IPv4(239, 255, 90, 90), Port: 9003})
	if raw, err := c.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) { setBroadcast(int(fd)) })
		c.WriteToUDP(q, &net.UDPAddr{IP: bcast, Port: 9003})
	}
	found := map[string]coreInfo{}
	buf := make([]byte, 4096)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		c.SetReadDeadline(deadline)
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		typ, p, ok := soodDecode(buf[:n])
		if !ok || typ != 'R' || p["service_id"] != roonCoreServiceID {
			continue
		}
		ip := src.IP.To4().String()
		found[ip] = coreInfo{IP: ip, Name: p["name"], Version: p["display_version"], ID: p["unique_id"], HTTPPort: p["http_port"]}
	}
	var out []coreInfo
	for _, v := range found {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}
