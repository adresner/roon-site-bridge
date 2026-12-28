package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*.html web/style.css web/app.js
var webFS embed.FS

// agentReport is what an agent sends in its heartbeat (see Agent.report).
type agentReport struct {
	Site      string       `json:"site"`
	Version   string       `json:"version"`
	LanIP     string       `json:"lan_ip"`
	LanNet    string       `json:"lan_net"`
	Interface string       `json:"interface"`
	Update    string       `json:"update_status"`
	Uptime    int          `json:"uptime_sec"`
	Endpoints []epReport   `json:"endpoints"`
	NotShared []candReport `json:"not_shared"`
}

const (
	sessionCookie = "rsb_session"
	sessionTTL    = 30 * 24 * time.Hour
)

type session struct {
	csrf    string
	expires time.Time
}

type webUI struct {
	h     *Hub
	tmpl  map[string]*template.Template
	mu    sync.Mutex
	fails map[string]int // failed logins per client IP (reset on success)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (h *Hub) webServer() {
	if strings.EqualFold(h.cfg.WebListen, "off") {
		return
	}
	w := &webUI{h: h, fails: map[string]int{}, tmpl: map[string]*template.Template{}}
	h.web = w
	funcs := template.FuncMap{
		"ago":      fmtAgo,
		"since":    func(t time.Time) string { return fmtAgo(int(time.Since(t).Seconds())) },
		"clock":    func(t time.Time) string { return t.Format("15:04:05") },
		"proto":    protoLabel,
		"join":     strings.Join,
		"contains": strings.Contains,
		"has": func(list []string, s string) bool {
			for _, x := range list {
				if x == s {
					return true
				}
			}
			return false
		},
	}
	for _, page := range []string{"login", "dashboard", "device", "activity", "settings", "sites"} {
		w.tmpl[page] = template.Must(template.New("layout.html").Funcs(funcs).ParseFS(webFS, "web/layout.html", "web/"+page+".html"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /style.css", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/css; charset=utf-8")
		rw.Header().Set("Cache-Control", "max-age=300")
		b, _ := webFS.ReadFile("web/style.css")
		rw.Write(b)
	})
	mux.HandleFunc("GET /app.js", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		rw.Header().Set("Cache-Control", "max-age=300")
		b, _ := webFS.ReadFile("web/app.js")
		rw.Write(b)
	})
	mux.HandleFunc("GET /login", w.loginPage)
	mux.HandleFunc("POST /login", w.loginPost)
	mux.HandleFunc("POST /logout", w.auth(w.logout))
	mux.HandleFunc("GET /{$}", w.auth(w.dashboard))
	mux.HandleFunc("GET /device", w.auth(w.devicePage))
	mux.HandleFunc("POST /device/save", w.auth(w.deviceSave))
	mux.HandleFunc("POST /device/delete", w.auth(w.deviceDelete))
	mux.HandleFunc("POST /device/toggle", w.auth(w.deviceToggle))
	mux.HandleFunc("POST /device/pause", w.auth(w.devicePause))
	mux.HandleFunc("GET /activity", w.auth(w.activity))
	mux.HandleFunc("GET /settings", w.auth(w.settings))
	mux.HandleFunc("POST /settings/password", w.auth(w.passwordPost))
	mux.HandleFunc("POST /settings/save", w.auth(w.settingsSave))
	mux.HandleFunc("GET /sites", w.auth(w.sitesPage))
	mux.HandleFunc("POST /roon/control", w.auth(w.roonControl))
	mux.HandleFunc("GET /api/roon", w.auth(func(rw http.ResponseWriter, r *http.Request, _ *session) {
		rw.Header().Set("Content-Type", "application/json")
		w.h.roon.mu.Lock()
		defer w.h.roon.mu.Unlock()
		json.NewEncoder(rw).Encode(map[string]any{"state": w.h.roon.state, "detail": w.h.roon.detail, "zones": w.h.roon.zones})
	}))
	mux.HandleFunc("POST /sites/save", w.auth(w.siteSave))
	mux.HandleFunc("POST /sites/delete", w.auth(w.siteDelete))
	mux.HandleFunc("POST /sites/rotate", w.auth(w.siteRotate))
	// Agent installer: no login, a per-site token in the URL (see installToken).
	mux.HandleFunc("GET /agent/{site}/install.sh", w.agentInstall)
	mux.HandleFunc("GET /agent/{site}/config.json", w.agentConfig)
	mux.HandleFunc("GET /agent/{site}/bin", w.agentBinary)
	mux.HandleFunc("GET /agent/{site}/bin.gz", w.agentBinaryGz)
	mux.HandleFunc("GET /api/status", w.auth(func(rw http.ResponseWriter, r *http.Request, _ *session) {
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(h.status())
	}))
	srv := &http.Server{Addr: h.cfg.WebListen, Handler: secHeaders(mux), ReadHeaderTimeout: 10 * time.Second}
	if readPasswordHash(h.cfgPath) == "" {
		log.Printf("[web] admin password not set — run: roon-site-bridge passwd")
	}
	log.Printf("[web] admin UI on http://%s", displayAddr(h.cfg.WebListen, h.lanIP))
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("[web] %v", err)
	}
}

func displayAddr(listen string, lan net.IP) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || host == "" || host == "0.0.0.0" {
		return net.JoinHostPort(lan.String(), port)
	}
	return listen
}

func secHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hd := rw.Header()
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(rw, r)
	})
}

// --- auth ---

func (w *webUI) auth(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		var s *session
		if c, err := r.Cookie(sessionCookie); err == nil {
			s = w.checkToken(c.Value)
		}
		if s == nil {
			if r.Method == http.MethodGet {
				http.Redirect(rw, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(rw, "not logged in", http.StatusUnauthorized)
			}
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
				http.Error(rw, "form expired — reload the page and try again", http.StatusForbidden)
				return
			}
		}
		next(rw, r, s)
	}
}

func clientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (w *webUI) loginPage(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, "login", nil, map[string]any{
		"NoPassword": readPasswordHash(w.h.cfgPath) == "",
		"Error":      r.URL.Query().Get("e"),
	})
}

func (w *webUI) loginPost(rw http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	w.mu.Lock()
	fails := w.fails[ip]
	w.mu.Unlock()
	if fails > 3 { // slow down guessing
		time.Sleep(time.Duration(min(fails, 10)) * time.Second)
	}
	stored := readPasswordHash(w.h.cfgPath)
	if stored == "" || !checkPassword(stored, r.FormValue("password")) {
		w.mu.Lock()
		w.fails[ip]++
		w.mu.Unlock()
		log.Printf("[web] failed login from %s", ip)
		http.Redirect(rw, r, "/login?e=1", http.StatusSeeOther)
		return
	}
	w.mu.Lock()
	delete(w.fails, ip)
	w.mu.Unlock()
	// Lax, not Strict: Strict drops the cookie when the admin is opened from a link in another
	// app, which looks like being signed out. Every POST also needs the CSRF token.
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: w.newToken(stored), Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(sessionTTL.Seconds())})
	w.h.events.add("", "Admin signed in from %s", ip)
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

// Sessions are signed tokens, not server memory, so they survive hub restarts.
// token = "<expiry unix>.<nonce>.<hmac>", keyed by the current password hash: changing the
// password signs out every browser.
func sessionKey(pwHash string) []byte {
	k := sha256.Sum256([]byte("rsb-session-v1\x00" + pwHash))
	return k[:]
}

func (w *webUI) newToken(pwHash string) string {
	body := fmt.Sprintf("%d.%s", time.Now().Add(sessionTTL).Unix(), randHex(12))
	m := hmac.New(sha256.New, sessionKey(pwHash))
	m.Write([]byte(body))
	return body + "." + hex.EncodeToString(m.Sum(nil))
}

func (w *webUI) checkToken(tok string) *session {
	pwHash := readPasswordHash(w.h.cfgPath)
	i := strings.LastIndexByte(tok, '.')
	if pwHash == "" || i < 0 {
		return nil
	}
	body, sig := tok[:i], tok[i+1:]
	key := sessionKey(pwHash)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(body))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(m.Sum(nil))), []byte(sig)) != 1 {
		return nil
	}
	exp, err := strconv.ParseInt(strings.SplitN(body, ".", 2)[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return nil
	}
	c := hmac.New(sha256.New, key)
	c.Write([]byte("csrf\x00" + tok))
	return &session{csrf: hex.EncodeToString(c.Sum(nil))[:32], expires: time.Unix(exp, 0)}
}

func (w *webUI) logout(rw http.ResponseWriter, r *http.Request, _ *session) {
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

// --- views ---

type epView struct {
	Name, MAC, LastHeard, StandIn, AdvertiseIP string
	IPs                                        []string
	Protocols                                  []string
	Heard, Paused                              bool
}

type siteView struct {
	Name, AgentIP, Heartbeat, AgentVersion string
	Online                                 bool
	Out, In, Rejected                      uint64
	Shared                                 []epView
	NotShared                              []candReport
}

func (w *webUI) sites() []siteView {
	var out []siteView
	for _, s := range w.h.sites {
		eps := s.endpoints()
		s.mu.Lock()
		v := siteView{Name: s.cfg.Name, AgentIP: s.addr.IP.String(), Online: s.online, AgentVersion: s.report.Version,
			Out: s.discoveryOut.Load(), In: s.repliesIn.Load(), Rejected: s.rejected.Load(), Heartbeat: "never"}
		if !s.lastHB.IsZero() {
			v.Heartbeat = fmtAgo(int(time.Since(s.lastHB).Seconds()))
		}
		rep := map[string]epReport{}
		for _, e := range s.report.Endpoints {
			rep[e.MAC] = e
		}
		shared := map[string]bool{} // "mac/proto" already shared
		for _, e := range eps {
			for _, p := range e.Protocols {
				shared[e.MAC+"/"+p] = true
			}
			ev := epView{Name: e.Name, MAC: e.MAC, Protocols: e.Protocols, LastHeard: "never", Paused: e.Paused, StandIn: e.StandIn, AdvertiseIP: e.AdvertiseIP}
			if r, ok := rep[e.MAC]; ok {
				ev.IPs = r.IPs
				if r.LastSeenSec >= 0 {
					ev.Heard, ev.LastHeard = true, fmtAgo(r.LastSeenSec)
				}
			}
			v.Shared = append(v.Shared, ev)
		}
		for _, c := range s.report.NotShared {
			if c.Proto == "" {
				c.Proto = kindProto(c.Kind)
			}
			if c.MAC == "" || !shared[c.MAC+"/"+c.Proto] {
				v.NotShared = append(v.NotShared, c)
			}
		}
		sort.SliceStable(v.NotShared, func(i, j int) bool { return v.NotShared[i].Kind < v.NotShared[j].Kind })
		s.mu.Unlock()
		sort.Slice(v.Shared, func(i, j int) bool { return strings.ToLower(v.Shared[i].Name) < strings.ToLower(v.Shared[j].Name) })
		out = append(out, v)
	}
	return out
}

func (w *webUI) dashboard(rw http.ResponseWriter, r *http.Request, s *session) {
	w.render(rw, "dashboard", s, map[string]any{
		"Sites":     w.sites(),
		"Cores":     w.h.cfg.CoreIPs,
		"Uptime":    strings.TrimSuffix(fmtAgo(int(time.Since(w.h.started).Seconds())), " ago"),
		"Delivered": w.h.delivered.Load(),
		"Events":    w.h.events.recent(8),
		"Findings":  w.h.checks(),
		"Roon":      w.roonView(),
		"Msg":       r.URL.Query().Get("msg"),
		"AllProtos": allProtos(),
	})
}

func (w *webUI) activity(rw http.ResponseWriter, r *http.Request, s *session) {
	w.render(rw, "activity", s, map[string]any{"Events": w.h.events.recent(300)})
}

type ifaceOpt struct{ Name, Addr string }

func (w *webUI) settings(rw http.ResponseWriter, r *http.Request, s *session) {
	var ifs []ifaceOpt
	if all, err := net.Interfaces(); err == nil {
		for _, i := range all {
			if ip, n, err := ifaceIPv4(i.Name); err == nil && !ip.IsLoopback() {
				ones, _ := n.Mask.Size()
				ifs = append(ifs, ifaceOpt{i.Name, fmt.Sprintf("%s/%d", ip, ones)})
			}
		}
	}
	data := map[string]any{
		"Cores": strings.Join(w.h.cfg.CoreIPs, ", "), "Delivery": w.h.cfg.CoreDelivery, "Interface": w.h.cfg.Interface,
		"Interfaces": ifs, "LanIP": w.h.lanIP.String(), "LanNet": w.h.lanNet.String(), "Tunnel": portOf(w.h.cfg.TunnelListen),
		"CfgPath": w.h.cfgPath, "Debug": w.h.cfg.Debug, "WebListen": w.h.cfg.WebListen, "HubAddress": w.h.cfg.HubAddress,
		"StandInRange": w.h.cfg.StandInRange, "AutoUpdate": w.h.cfg.AgentAutoUpdate == nil || *w.h.cfg.AgentAutoUpdate,
		"Msg": r.URL.Query().Get("msg"), "Err": r.URL.Query().Get("err"),
	}
	if r.URL.Query().Get("detect") == "1" {
		found, err := detectCores(w.h.lanIP, w.h.bcast, 3*time.Second)
		data["Detected"], data["Detecting"] = found, true
		if err != nil {
			data["Err"] = "Detect failed: " + err.Error()
		}
		cur := map[string]bool{}
		for _, c := range w.h.cfg.CoreIPs {
			cur[c] = true
		}
		data["CurCores"] = cur
	}
	w.render(rw, "settings", s, data)
}

func (w *webUI) passwordPost(rw http.ResponseWriter, r *http.Request, s *session) {
	cur, nw, nw2 := r.FormValue("current"), r.FormValue("new"), r.FormValue("new2")
	fail := func(m string) { http.Redirect(rw, r, "/settings?err="+url.QueryEscape(m), http.StatusSeeOther) }
	if !checkPassword(readPasswordHash(w.h.cfgPath), cur) {
		fail("Current password is wrong.")
		return
	}
	if len(nw) < 8 {
		fail("New password must be at least 8 characters.")
		return
	}
	if nw != nw2 {
		fail("The two new passwords don't match.")
		return
	}
	hash, err := hashPassword(nw)
	if err == nil {
		w.h.cfgMu.Lock()
		err = updateConfigFile(w.h.cfgPath, "admin_password_hash", hash)
		w.h.cfgMu.Unlock()
	}
	if err != nil {
		fail("Could not save: " + err.Error())
		return
	}
	w.h.events.add("", "Admin password changed")
	http.Redirect(rw, r, "/settings?msg="+url.QueryEscape("Password changed."), http.StatusSeeOther)
}

func (w *webUI) site(name string) *siteState {
	for _, s := range w.h.sites {
		if s.cfg.Name == name {
			return s
		}
	}
	return nil
}

// devicePage: edit a shared device (?site&mac), or add one (?site[&mac&kind&ip] prefilled from "seen").
func (w *webUI) devicePage(rw http.ResponseWriter, r *http.Request, s *session) {
	q := r.URL.Query()
	st := w.site(q.Get("site"))
	if st == nil {
		http.Error(rw, "unknown site", http.StatusNotFound)
		return
	}
	data := map[string]any{"Site": st.cfg.Name, "IP": q.Get("ip"), "Err": q.Get("err")}
	mac := q.Get("mac")
	if q.Get("edit") == "1" {
		for _, e := range st.endpoints() {
			if e.MAC == mac {
				data["Edit"], data["OrigMAC"], data["Name"], data["MAC"], data["Protocols"], data["AdvertiseIP"] = true, e.MAC, e.Name, e.MAC, e.Protocols, e.AdvertiseIP
			}
		}
		if data["Edit"] == nil {
			http.Error(rw, "device not found", http.StatusNotFound)
			return
		}
	} else {
		name := q.Get("name")
		data["MAC"], data["Protocols"], data["Name"] = mac, []string{kindProto(q.Get("kind"))}, name
		// Adding a protocol to a device that's already shared: edit that entry instead.
		for _, e := range st.endpoints() {
			if e.MAC != "" && e.MAC == mac {
				data["Edit"], data["OrigMAC"], data["Name"], data["AdvertiseIP"] = true, e.MAC, e.Name, e.AdvertiseIP
				data["Protocols"] = append(append([]string(nil), e.Protocols...), kindProto(q.Get("kind")))
			}
		}
	}
	data["AllProtocols"] = allProtos()
	w.render(rw, "device", s, data)
}

func allProtos() []map[string]string {
	var all []map[string]string
	for _, p := range protocols {
		all = append(all, map[string]string{"ID": p.Name, "Label": protoLabel(p.Name), "Help": protoHelp(p.Name)})
	}
	return all
}

// backToSite returns to the dashboard at that site's card, with a message.
func backToSite(rw http.ResponseWriter, r *http.Request, site, msg string) {
	http.Redirect(rw, r, "/?msg="+url.QueryEscape(msg)+"#site-"+url.PathEscape(site), http.StatusSeeOther)
}

// deviceToggle turns one protocol on or off for a shared device, from the dashboard.
func (w *webUI) deviceToggle(rw http.ResponseWriter, r *http.Request, _ *session) {
	st := w.site(r.FormValue("site"))
	proto := r.FormValue("proto")
	if st == nil || !validProto(proto) {
		http.Error(rw, "bad request", http.StatusBadRequest)
		return
	}
	mac := r.FormValue("mac")
	var name string
	on := false
	err := w.h.editEndpoints(st, func(eps []Endpoint) ([]Endpoint, error) {
		for i, e := range eps {
			if e.MAC != mac {
				continue
			}
			name = e.Name
			var next []string
			for _, p := range e.Protocols {
				if p != proto {
					next = append(next, p)
				}
			}
			if len(next) == len(e.Protocols) {
				next, on = append(next, proto), true
			}
			if len(next) == 0 {
				return nil, fmt.Errorf("%s is %s's only protocol. Use Pause or Stop sharing instead", protoLabel(proto), e.Name)
			}
			eps[i].Protocols = next
			return eps, nil
		}
		return nil, fmt.Errorf("device not found")
	})
	if err != nil {
		backToSite(rw, r, st.cfg.Name, "Not changed: "+err.Error()+".")
		return
	}
	state := "off"
	if on {
		state = "on"
	}
	w.h.events.add(st.cfg.Name, "Admin turned %s %s for %s at %s", protoLabel(proto), state, name, st.cfg.Name)
	backToSite(rw, r, st.cfg.Name, fmt.Sprintf("%s %s for %s.", protoLabel(proto), state, name))
}

// devicePause stops or resumes sharing a device without removing it.
func (w *webUI) devicePause(rw http.ResponseWriter, r *http.Request, _ *session) {
	st := w.site(r.FormValue("site"))
	if st == nil {
		http.Error(rw, "unknown site", http.StatusNotFound)
		return
	}
	mac, pause := r.FormValue("mac"), r.FormValue("paused") == "1"
	var name string
	err := w.h.editEndpoints(st, func(eps []Endpoint) ([]Endpoint, error) {
		for i, e := range eps {
			if e.MAC == mac {
				name = e.Name
				eps[i].Paused = pause
				return eps, nil
			}
		}
		return nil, fmt.Errorf("device not found")
	})
	if err != nil {
		backToSite(rw, r, st.cfg.Name, "Not changed: "+err.Error()+".")
		return
	}
	verb := "Resumed sharing"
	if pause {
		verb = "Paused sharing"
	}
	w.h.events.add(st.cfg.Name, "Admin: %s %s at %s", strings.ToLower(verb), name, st.cfg.Name)
	backToSite(rw, r, st.cfg.Name, fmt.Sprintf("%s %s.", verb, name))
}

func protoHelp(p string) string {
	switch p {
	case "raat":
		return "Roon Ready devices (e.g. Holo Red), Roon Bridge, and Roon apps on Macs/phones that need to find the Core."
	case "sonos":
		return "Native Sonos. Note: Roon appears to accept native Sonos only on the Core's own network; use AirPlay for Sonos at other sites."
	case "airplay":
		return "AirPlay speakers (incl. Sonos via AirPlay). For a Sonos stereo pair, share the speaker that announces AirPlay."
	}
	return ""
}

func (w *webUI) deviceSave(rw http.ResponseWriter, r *http.Request, _ *session) {
	st := w.site(r.FormValue("site"))
	if st == nil {
		http.Error(rw, "unknown site", http.StatusNotFound)
		return
	}
	orig := r.FormValue("orig_mac")
	back := func(m string) {
		v := url.Values{"site": {st.cfg.Name}, "mac": {r.FormValue("mac")}, "err": {m}}
		if orig != "" {
			v.Set("edit", "1")
			v.Set("mac", orig)
		}
		http.Redirect(rw, r, "/device?"+v.Encode(), http.StatusSeeOther)
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" || len(name) > 60 {
		back("Give the device a name (up to 60 characters).")
		return
	}
	mac, err := normMAC(r.FormValue("mac"))
	if err != nil {
		back("That MAC address doesn't look right. Use the form aa:bb:cc:dd:ee:ff.")
		return
	}
	advIP := strings.TrimSpace(r.FormValue("advertise_ip"))
	if advIP != "" {
		ip := net.ParseIP(advIP).To4()
		if ip == nil {
			back("VPN / reachable IP must be a valid IPv4 address (e.g. 100.64.0.5), or left blank.")
			return
		}
		advIP = ip.String()
	}
	var protos []string
	for _, p := range r.Form["protocols"] {
		if validProto(p) {
			protos = append(protos, p)
		}
	}
	if len(protos) == 0 {
		back("Pick at least one protocol.")
		return
	}
	ep := Endpoint{Name: name, MAC: mac, Protocols: protos, AdvertiseIP: advIP}
	verb := "shared"
	err = w.h.editEndpoints(st, func(eps []Endpoint) ([]Endpoint, error) {
		for _, e := range eps {
			if e.MAC == mac && e.MAC != orig {
				return nil, fmt.Errorf("%s is already shared at %s as %q.", mac, st.cfg.Name, e.Name)
			}
		}
		if orig == "" {
			return append(eps, ep), nil
		}
		for i, e := range eps {
			if e.MAC == orig {
				ep.Paused = e.Paused
				eps[i] = ep
				verb = "updated"
				return eps, nil
			}
		}
		return nil, fmt.Errorf("device no longer exists (changed in another window?)")
	})
	if err != nil {
		back(err.Error())
		return
	}
	w.h.events.add(st.cfg.Name, "Admin %s %s (%s) at %s: %s", verb, name, mac, st.cfg.Name, protoList(protos))
	http.Redirect(rw, r, "/?msg="+url.QueryEscape(fmt.Sprintf("%s %s at %s.", strings.ToUpper(verb[:1])+verb[1:], name, st.cfg.Name)), http.StatusSeeOther)
}

func (w *webUI) deviceDelete(rw http.ResponseWriter, r *http.Request, _ *session) {
	st := w.site(r.FormValue("site"))
	if st == nil {
		http.Error(rw, "unknown site", http.StatusNotFound)
		return
	}
	mac := r.FormValue("mac")
	var name string
	err := w.h.editEndpoints(st, func(eps []Endpoint) ([]Endpoint, error) {
		for i, e := range eps {
			if e.MAC == mac {
				name = e.Name
				return append(eps[:i], eps[i+1:]...), nil
			}
		}
		return nil, fmt.Errorf("device not found")
	})
	if err != nil {
		http.Redirect(rw, r, "/?msg="+url.QueryEscape("Not removed: "+err.Error()), http.StatusSeeOther)
		return
	}
	w.h.events.add(st.cfg.Name, "Admin stopped sharing %s (%s) at %s", name, mac, st.cfg.Name)
	http.Redirect(rw, r, "/?msg="+url.QueryEscape(fmt.Sprintf("Stopped sharing %s at %s.", name, st.cfg.Name)), http.StatusSeeOther)
}

func protoList(p []string) string {
	var l []string
	for _, x := range p {
		l = append(l, protoLabel(x))
	}
	return strings.Join(l, ", ")
}

// editEndpoints applies fn to a site's allow-list, saves the config file, then applies it live
// and pushes it to the agent. Nothing changes in memory if saving fails.
func (h *Hub) editEndpoints(s *siteState, fn func([]Endpoint) ([]Endpoint, error)) error {
	h.cfgMu.Lock()
	defer h.cfgMu.Unlock()
	next, err := fn(s.endpoints())
	if err != nil {
		return err
	}
	var sites []Site
	for _, x := range h.sites {
		site := x.cfg
		if x == s {
			site.Endpoints = next
		} else {
			site.Endpoints = x.endpoints()
		}
		if site.Endpoints == nil {
			site.Endpoints = []Endpoint{}
		}
		sites = append(sites, site)
	}
	if _, err := assignStandIns(sites, h.cfg.StandInRange); err != nil {
		return err
	}
	if err := updateConfigFile(h.cfgPath, "sites", sites); err != nil {
		return err
	}
	active := map[string]bool{}
	for i, x := range h.sites {
		x.mu.Lock()
		x.cfg.Endpoints = sites[i].Endpoints
		x.mu.Unlock()
		for _, e := range sites[i].Endpoints {
			if e.StandIn != "" && !e.Paused && e.Has("airplay") {
				active[e.StandIn] = true
			}
		}
	}
	h.si.sync(active)
	h.pushConfig(s)
	log.Printf("[hub] site %s allow-list now %d endpoint(s) (saved)", s.cfg.Name, len(next))
	return nil
}

func (w *webUI) render(rw http.ResponseWriter, page string, s *session, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Page"] = page
	data["Live"] = page == "dashboard" || page == "activity"
	data["Version"] = version
	if s != nil {
		data["CSRF"] = s.csrf
		data["LoggedIn"] = true
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	if err := w.tmpl[page].Execute(rw, data); err != nil {
		log.Printf("[web] render %s: %v", page, err)
	}
}

func fmtAgo(sec int) string {
	switch {
	case sec < 0:
		return "never"
	case sec < 60:
		return fmt.Sprintf("%ds ago", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm ago", sec/60)
	case sec < 86400:
		return fmt.Sprintf("%dh %dm ago", sec/3600, sec%3600/60)
	}
	return fmt.Sprintf("%dd ago", sec/86400)
}

// remoteNames maps lower-cased names of shared remote devices (as configured, and as their
// AirPlay announcements name them) to their site, to spot remote zones in Roon.
func (w *webUI) roonView() roonView {
	if w.h.roon == nil {
		return roonView{State: "off"}
	}
	return w.h.roon.view(w.h.remoteNames())
}

func (w *webUI) roonControl(rw http.ResponseWriter, r *http.Request, _ *session) {
	zone, ctl := r.FormValue("zone"), r.FormValue("control")
	switch ctl {
	case "play", "pause", "stop", "playpause", "next", "previous":
	default:
		http.Error(rw, "bad control", http.StatusBadRequest)
		return
	}
	msg := "Sent " + ctl + "."
	if err := w.h.roon.control(zone, ctl); err != nil {
		msg = "Roon: " + err.Error()
	}
	http.Redirect(rw, r, "/?msg="+url.QueryEscape(msg)+"#roon", http.StatusSeeOther)
}
