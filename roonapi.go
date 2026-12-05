package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Roon extension (the public Roon API, as in RoonLabs/node-roon-api): WebSocket to the Core's
// http_port at /api, carrying MOO messages:
//
//	MOO/1 REQUEST service/method | MOO/1 CONTINUE name | MOO/1 COMPLETE name
//	Request-Id: N
//	[Content-Length: L
//	 Content-Type: application/json]
//	<blank line><body>
//
// The bridge uses it read-mostly: zone list, state and now-playing, plus play/pause/stop from
// the web admin. The user approves it once in Roon → Settings → Extensions.

const (
	roonExtID       = "com.roon-site-bridge.hub"
	roonTransport   = "com.roonlabs.transport:2"
	roonPingSvc     = "com.roonlabs.ping:1"
	roonStatusSvc   = "com.roonlabs.status:1"
	roonRegistrySvc = "com.roonlabs.registry:1"
)

type mooMsg struct {
	Verb, Service, Name string
	ReqID               int
	Body                []byte
}

func mooEncode(firstLine string, reqID int, body any) []byte {
	var b bytes.Buffer
	b.WriteString(firstLine + "\n")
	fmt.Fprintf(&b, "Request-Id: %d\n", reqID)
	var js []byte
	if body != nil {
		js, _ = json.Marshal(body)
		fmt.Fprintf(&b, "Content-Length: %d\nContent-Type: application/json\n", len(js))
	}
	b.WriteString("\n")
	b.Write(js)
	return b.Bytes()
}

func mooParse(p []byte) (*mooMsg, error) {
	head, body, ok := bytes.Cut(p, []byte("\n\n"))
	if !ok {
		return nil, errors.New("moo: no header end")
	}
	lines := strings.Split(string(head), "\n")
	f := strings.SplitN(lines[0], " ", 3)
	if len(f) != 3 || !strings.HasPrefix(f[0], "MOO/") {
		return nil, fmt.Errorf("moo: bad first line %q", lines[0])
	}
	m := &mooMsg{Verb: f[1], ReqID: -1}
	if m.Verb == "REQUEST" {
		svc, name, ok := strings.Cut(f[2], "/")
		if !ok {
			return nil, fmt.Errorf("moo: bad request name %q", f[2])
		}
		m.Service, m.Name = svc, name
	} else {
		m.Name = f[2]
	}
	clen := -1
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Request-Id":
			m.ReqID, _ = strconv.Atoi(v)
		case "Content-Length":
			clen, _ = strconv.Atoi(v)
		}
	}
	if m.ReqID < 0 {
		return nil, errors.New("moo: missing Request-Id")
	}
	if clen > 0 {
		if clen > len(body) {
			return nil, errors.New("moo: short body")
		}
		m.Body = body[:clen]
	}
	return m, nil
}

// --- zone model (the parts the web admin shows) ---

type roonZone struct {
	ZoneID         string       `json:"zone_id"`
	DisplayName    string       `json:"display_name"`
	State          string       `json:"state"`
	IsPlayAllowed  bool         `json:"is_play_allowed"`
	IsPauseAllowed bool         `json:"is_pause_allowed"`
	Outputs        []roonOutput `json:"outputs"`
	NowPlaying     *struct {
		SeekPosition *float64 `json:"seek_position"`
		Length       float64  `json:"length"`
		TwoLine      struct {
			Line1 string `json:"line1"`
			Line2 string `json:"line2"`
		} `json:"two_line"`
	} `json:"now_playing"`
}

type roonOutput struct {
	OutputID       string `json:"output_id"`
	DisplayName    string `json:"display_name"`
	SourceControls []struct {
		DisplayName string `json:"display_name"`
		Status      string `json:"status"`
	} `json:"source_controls"`
	Volume *struct {
		Type    string   `json:"type"`
		Value   *float64 `json:"value"`
		IsMuted bool     `json:"is_muted"`
	} `json:"volume"`
}

type roonClient struct {
	h *Hub

	mu          sync.Mutex
	state       string // "off", "connecting", "waiting" (for approval), "connected", "error"
	detail      string
	coreName    string
	coreVersion string
	zones       map[string]*roonZone
	ws          *wsConn
	reqID       int
	pending     map[int]func(*mooMsg)
	statusSubs  []int
	lastStatus  string
}

func newRoonClient(h *Hub) *roonClient {
	return &roonClient{h: h, state: "connecting", zones: map[string]*roonZone{}, pending: map[int]func(*mooMsg){}}
}

func (r *roonClient) set(state, detail string) {
	r.mu.Lock()
	r.state, r.detail = state, detail
	r.mu.Unlock()
}

func (r *roonClient) run() {
	for {
		err := r.session()
		r.mu.Lock()
		r.zones = map[string]*roonZone{}
		r.pending = map[int]func(*mooMsg){}
		r.statusSubs = nil
		r.ws = nil
		wasConnected := r.state == "connected"
		r.mu.Unlock()
		if err != nil {
			r.set("error", err.Error())
			if wasConnected {
				log.Printf("[roon] connection lost: %v", err)
				r.h.events.add("", "Roon API connection lost: %v", err)
			}
		}
		time.Sleep(10 * time.Second)
	}
}

// coreAddr finds the Core's API port: SOOD reports http_port; 9330 is Roon's default.
func (r *roonClient) coreAddr() string {
	core := r.h.cores[0]
	port := "9330"
	if found, err := detectCores(r.h.lanIP, r.h.bcast, 2*time.Second); err == nil {
		for _, c := range found {
			if c.IP == core.String() && c.HTTPPort != "" {
				port = c.HTTPPort
				r.mu.Lock()
				r.coreName, r.coreVersion = c.Name, c.Version
				r.mu.Unlock()
			}
		}
	}
	return net.JoinHostPort(core.String(), port)
}

func (r *roonClient) send(name string, body any, cb func(*mooMsg)) error {
	r.mu.Lock()
	ws := r.ws
	id := r.reqID
	r.reqID++
	if cb != nil {
		r.pending[id] = cb
	}
	r.mu.Unlock()
	if ws == nil {
		return errors.New("not connected to Roon")
	}
	return ws.Send(mooEncode("MOO/1 REQUEST "+name, id, body))
}

func (r *roonClient) reply(verb string, reqID int, name string, body any) {
	r.mu.Lock()
	ws := r.ws
	r.mu.Unlock()
	if ws != nil {
		ws.Send(mooEncode("MOO/1 "+verb+" "+name, reqID, body))
	}
}

func (r *roonClient) session() error {
	if len(r.h.cores) == 0 {
		return errors.New("no Roon Core configured")
	}
	r.set("connecting", "")
	addr := r.coreAddr()
	ws, err := wsDial(addr, "/api", 10*time.Second)
	if err != nil {
		return fmt.Errorf("can't reach Roon at %s: %v", addr, err)
	}
	defer ws.Close()
	r.mu.Lock()
	r.ws = ws
	r.mu.Unlock()

	done := make(chan struct{})
	defer close(done)
	go func() { // heartbeat, and keep Roon's extension status line current
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				ws.Ping()
				r.pushStatus(false)
			}
		}
	}()

	r.send(roonRegistrySvc+"/info", nil, func(m *mooMsg) {
		var info struct {
			CoreID         string `json:"core_id"`
			DisplayName    string `json:"display_name"`
			DisplayVersion string `json:"display_version"`
		}
		json.Unmarshal(m.Body, &info)
		r.mu.Lock()
		r.coreName, r.coreVersion = info.DisplayName, info.DisplayVersion
		r.mu.Unlock()
		reg := map[string]any{
			"extension_id": roonExtID, "display_name": "Roon Site Bridge", "display_version": version,
			"publisher": "Roon Site Bridge", "email": "noreply@localhost",
			"website":           "https://github.com/roon-site-bridge/roon-site-bridge",
			"required_services": []string{roonTransport}, "optional_services": []string{},
			"provided_services": []string{roonPingSvc, roonStatusSvc},
		}
		if tok := r.h.cfg.RoonTokens[info.CoreID]; tok != "" {
			reg["token"] = tok
		}
		r.set("waiting", "")
		r.send(roonRegistrySvc+"/register", reg, func(m *mooMsg) {
			if m.Name != "Registered" {
				r.set("error", "Roon refused registration: "+m.Name)
				return
			}
			var regd struct {
				CoreID string `json:"core_id"`
				Token  string `json:"token"`
			}
			json.Unmarshal(m.Body, &regd)
			r.saveToken(regd.CoreID, regd.Token)
			r.set("connected", "")
			log.Printf("[roon] extension enabled in Roon (%s)", info.DisplayName)
			r.h.events.add("", "Connected to Roon (%s) as an extension", info.DisplayName)
			r.subscribeZones()
		})
	})

	for {
		p, err := ws.Read(35 * time.Second)
		if err != nil {
			return err
		}
		m, err := mooParse(p)
		if err != nil {
			return err
		}
		if m.Verb == "REQUEST" {
			r.serve(m)
			continue
		}
		r.mu.Lock()
		cb := r.pending[m.ReqID]
		if m.Verb == "COMPLETE" {
			delete(r.pending, m.ReqID)
		}
		r.mu.Unlock()
		if cb != nil {
			cb(m)
		}
	}
}

// serve answers the services this extension provides to Roon.
func (r *roonClient) serve(m *mooMsg) {
	switch m.Service + "/" + m.Name {
	case roonPingSvc + "/ping":
		r.reply("COMPLETE", m.ReqID, "Success", nil)
	case roonStatusSvc + "/subscribe_status":
		r.mu.Lock()
		r.statusSubs = append(r.statusSubs, m.ReqID)
		r.mu.Unlock()
		msg, bad := r.statusLine()
		r.reply("CONTINUE", m.ReqID, "Subscribed", map[string]any{"message": msg, "is_error": bad})
	case roonStatusSvc + "/unsubscribe_status":
		r.reply("COMPLETE", m.ReqID, "Unsubscribed", nil)
	case roonStatusSvc + "/get_status":
		msg, bad := r.statusLine()
		r.reply("COMPLETE", m.ReqID, "Success", map[string]any{"message": msg, "is_error": bad})
	default:
		r.reply("COMPLETE", m.ReqID, "InvalidRequest", map[string]any{"error": "unknown request: " + m.Service + "/" + m.Name})
	}
}

// statusLine is what Roon shows under the extension in Settings → Extensions.
func (r *roonClient) statusLine() (string, bool) {
	online, devices := 0, 0
	for _, s := range r.h.sites {
		s.mu.Lock()
		if s.online {
			online++
		}
		s.mu.Unlock()
		devices += len(s.activeEndpoints())
	}
	msg := fmt.Sprintf("%d of %d sites online · %d devices shared", online, len(r.h.sites), devices)
	return msg, online < len(r.h.sites)
}

func (r *roonClient) pushStatus(force bool) {
	msg, bad := r.statusLine()
	r.mu.Lock()
	subs := append([]int(nil), r.statusSubs...)
	changed := msg != r.lastStatus
	r.lastStatus = msg
	r.mu.Unlock()
	if !changed && !force {
		return
	}
	for _, id := range subs {
		r.reply("CONTINUE", id, "Changed", map[string]any{"message": msg, "is_error": bad})
	}
}

func (r *roonClient) saveToken(coreID, token string) {
	if coreID == "" || token == "" || r.h.cfg.RoonTokens[coreID] == token {
		return
	}
	h := r.h
	h.cfgMu.Lock()
	defer h.cfgMu.Unlock()
	toks := map[string]string{}
	for k, v := range h.cfg.RoonTokens {
		toks[k] = v
	}
	toks[coreID] = token
	if err := updateConfigFile(h.cfgPath, "roon_tokens", toks); err != nil {
		log.Printf("[roon] saving token: %v", err)
		return
	}
	h.cfg.RoonTokens = toks
}

func (r *roonClient) subscribeZones() {
	r.send(roonTransport+"/subscribe_zones", map[string]any{"subscription_key": 0}, func(m *mooMsg) {
		var u struct {
			Zones        []*roonZone `json:"zones"`
			ZonesAdded   []*roonZone `json:"zones_added"`
			ZonesChanged []*roonZone `json:"zones_changed"`
			ZonesRemoved []string    `json:"zones_removed"`
			SeekChanged  []struct {
				ZoneID       string   `json:"zone_id"`
				SeekPosition *float64 `json:"seek_position"`
			} `json:"zones_seek_changed"`
		}
		json.Unmarshal(m.Body, &u)
		r.mu.Lock()
		defer r.mu.Unlock()
		if m.Name == "Subscribed" {
			r.zones = map[string]*roonZone{}
		}
		for _, z := range append(append(u.Zones, u.ZonesAdded...), u.ZonesChanged...) {
			r.zones[z.ZoneID] = z
		}
		for _, id := range u.ZonesRemoved {
			delete(r.zones, id)
		}
		for _, s := range u.SeekChanged {
			if z := r.zones[s.ZoneID]; z != nil && z.NowPlaying != nil {
				z.NowPlaying.SeekPosition = s.SeekPosition
			}
		}
	})
}

// control sends play, pause, playpause, stop, previous or next to a zone and waits for Roon.
func (r *roonClient) control(zoneID, ctl string) error {
	ch := make(chan string, 1)
	err := r.send(roonTransport+"/control", map[string]any{"zone_or_output_id": zoneID, "control": ctl},
		func(m *mooMsg) { ch <- m.Name })
	if err != nil {
		return err
	}
	select {
	case res := <-ch:
		if res != "Success" {
			return fmt.Errorf("Roon said %s", res)
		}
		return nil
	case <-time.After(8 * time.Second):
		return errors.New("Roon didn't answer")
	}
}

// --- view for the web admin ---

type zoneView struct {
	ID, Name, State, Line1, Line2, Outputs, Progress string
	CanPlay, CanPause, Remote                        bool
	RemoteSite                                       string
}

type roonView struct {
	State, Detail, CoreName, CoreVersion string
	Zones                                []zoneView
}

func (r *roonClient) view(remoteNames map[string]string) roonView {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := roonView{State: r.state, Detail: r.detail, CoreName: r.coreName, CoreVersion: r.coreVersion}
	for _, z := range r.zones {
		zv := zoneView{ID: z.ZoneID, Name: z.DisplayName, State: z.State, CanPlay: z.IsPlayAllowed, CanPause: z.IsPauseAllowed}
		var outs []string
		for _, o := range z.Outputs {
			outs = append(outs, o.DisplayName)
			for _, n := range sourceNames(o) {
				if site, ok := matchRemote(remoteNames, n); ok {
					zv.Remote, zv.RemoteSite = true, site
				}
			}
		}
		zv.Outputs = strings.Join(outs, " + ")
		if np := z.NowPlaying; np != nil {
			zv.Line1, zv.Line2 = np.TwoLine.Line1, np.TwoLine.Line2
			if np.SeekPosition != nil && np.Length > 0 {
				zv.Progress = fmt.Sprintf("%s / %s", mmss(*np.SeekPosition), mmss(np.Length))
			}
		}
		v.Zones = append(v.Zones, zv)
	}
	sort.Slice(v.Zones, func(i, j int) bool {
		if v.Zones[i].Remote != v.Zones[j].Remote {
			return v.Zones[i].Remote
		}
		return strings.ToLower(v.Zones[i].Name) < strings.ToLower(v.Zones[j].Name)
	})
	return v
}

func sourceNames(o roonOutput) []string {
	var n []string
	for _, s := range o.SourceControls {
		n = append(n, s.DisplayName)
	}
	return n
}

func mmss(sec float64) string {
	s := int(sec)
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// matchRemote finds the site of a Roon device name: exact (normalized) match first, else a
// known name of two or more words that all appear in it ("Holo Red" ~ "Holo Audio Red").
func matchRemote(names map[string]string, device string) (string, bool) {
	d := normName(device)
	if site, ok := names[d]; ok {
		return site, true
	}
	have := map[string]bool{}
	for _, w := range strings.Fields(d) {
		have[w] = true
	}
	for n, site := range names {
		ws := strings.Fields(n)
		if len(ws) < 2 {
			continue
		}
		all := true
		for _, w := range ws {
			if !have[w] {
				all = false
				break
			}
		}
		if all {
			return site, true
		}
	}
	return "", false
}
