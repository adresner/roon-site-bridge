package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"text/template"
	"time"
)

//go:embed roon-site-bridge.service
var serviceUnit string

//go:embed com.roon-site-bridge.plist
var launchdPlist string

var siteNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$`)

// --- restart page: shown while the hub restarts to apply saved settings ---

func (w *webUI) restarting(rw http.ResponseWriter, next, msg string) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(rw, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="6;url=%s"><title>Restarting · Roon Site Bridge</title><link rel="stylesheet" href="/style.css"></head>
<body><main class="wrap"><section class="card narrow" style="margin-top:40px"><h1>Saved. Restarting the hub…</h1>
<p>%s</p><p class="muted">This page continues in a few seconds. <a href="%s">Continue now</a></p></section></main></body></html>`,
		template.HTMLEscapeString(next), template.HTMLEscapeString(msg), template.HTMLEscapeString(next))
}

// --- settings ---

func (w *webUI) settingsSave(rw http.ResponseWriter, r *http.Request, _ *session) {
	fail := func(m string) { http.Redirect(rw, r, "/settings?err="+url.QueryEscape(m), http.StatusSeeOther) }
	var cores []string
	for _, f := range strings.FieldsFunc(r.FormValue("cores"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' }) {
		ip := net.ParseIP(f).To4()
		if ip == nil {
			fail(fmt.Sprintf("%q isn't an IPv4 address.", f))
			return
		}
		cores = append(cores, ip.String())
	}
	if len(cores) == 0 {
		fail("Enter at least one Roon Core IP (use Detect if you're not sure).")
		return
	}
	iface := strings.TrimSpace(r.FormValue("interface"))
	if _, _, err := ifaceIPv4(iface); err != nil {
		fail(fmt.Sprintf("Interface %q has no IPv4 address on this machine.", iface))
		return
	}
	hubAddr := strings.TrimSpace(r.FormValue("hub_address"))
	if hubAddr != "" && net.ParseIP(hubAddr).To4() == nil {
		if _, err := net.LookupHost(hubAddr); err != nil {
			fail(fmt.Sprintf("Hub address %q is neither an IPv4 address nor a resolvable name.", hubAddr))
			return
		}
	}
	standin := strings.ReplaceAll(strings.TrimSpace(r.FormValue("standin_range")), " ", "")
	if standin != "" {
		pool, err := parseRange(standin)
		if err != nil {
			fail(err.Error())
			return
		}
		if !w.h.lanNet.Contains(pool[0]) {
			fail(fmt.Sprintf("Stand-in range must be on the hub's network (%s).", w.h.lanNet))
			return
		}
	}
	delivery := r.FormValue("delivery")
	if delivery != "unicast" && delivery != "broadcast" {
		delivery = "unicast"
	}
	web := strings.TrimSpace(r.FormValue("web_listen"))
	if web == "" {
		web = ":8080"
	}
	if _, _, err := net.SplitHostPort(web); err != nil && !strings.EqualFold(web, "off") {
		fail(fmt.Sprintf("Web admin address %q should look like :8080 or 10.1.0.20:8080.", web))
		return
	}
	fields := map[string]any{
		"core_ips": cores, "interface": iface, "core_delivery": delivery,
		"debug": r.FormValue("debug") == "on", "web_listen": web, "hub_address": nilIfEmpty(hubAddr),
		"standin_range": nilIfEmpty(standin), "agent_auto_update": r.FormValue("auto_update") == "on",
	}
	w.h.cfgMu.Lock()
	err := updateConfigFields(w.h.cfgPath, fields)
	w.h.cfgMu.Unlock()
	if err != nil {
		fail("Could not save: " + err.Error())
		return
	}
	w.h.events.add("", "Admin changed settings (Core %s); restarting", strings.Join(cores, ", "))
	next := "/settings?msg=" + url.QueryEscape("Settings saved.")
	if web != w.h.cfg.WebListen {
		next = "/"
	}
	w.restarting(rw, next, "Your settings are saved. Discovery pauses for a few seconds while the hub restarts.")
	restartSoon("settings changed")
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// --- sites ---

func (h *Hub) hubAddrForAgents() string {
	if h.cfg.HubAddress != "" {
		return h.cfg.HubAddress
	}
	return h.lanIP.String()
}

func (h *Hub) webURL() string {
	_, port, err := net.SplitHostPort(h.cfg.WebListen)
	if err != nil {
		port = "8080"
	}
	return "http://" + net.JoinHostPort(h.hubAddrForAgents(), port)
}

func installToken(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("rsb-install-v1"))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

func (h *Hub) installURL(s *siteState) string {
	return fmt.Sprintf("%s/agent/%s/install.sh?t=%s", h.webURL(), url.PathEscape(s.cfg.Name), installToken(s.key))
}

func (h *Hub) installCommand(s *siteState) string {
	return fmt.Sprintf("curl -fsSL '%s' | sudo sh", h.installURL(s))
}

func (h *Hub) installCommandWget(s *siteState) string {
	return fmt.Sprintf("wget -qO- '%s' | sudo sh", h.installURL(s))
}

type siteRow struct {
	Name, Agent, Status, Version, LanNet, Clock, Install, InstallWget, Update string
	Online, Never, Outdated                                                   bool
	Devices                                                                   int
}

func (w *webUI) sitesPage(rw http.ResponseWriter, r *http.Request, s *session) {
	var rows []siteRow
	for _, st := range w.h.sites {
		st.mu.Lock()
		row := siteRow{Name: st.cfg.Name, Agent: st.cfg.Agent, Online: st.online, Never: st.lastHB.IsZero(),
			Version: st.report.Version, LanNet: st.report.LanNet, Devices: len(st.cfg.Endpoints)}
		if !st.lastHB.IsZero() {
			row.Status = "heard " + fmtAgo(int(time.Since(st.lastHB).Seconds()))
			row.Clock = st.skew.Round(time.Second).String()
		}
		st.mu.Unlock()
		row.Install, row.InstallWget = w.h.installCommand(st), w.h.installCommandWget(st)
		row.Outdated = row.Version != "" && versionLess(row.Version, minAgentVersion)
		st.mu.Lock()
		row.Update = st.report.Update
		st.mu.Unlock()
		rows = append(rows, row)
	}
	q := r.URL.Query()
	w.render(rw, "sites", s, map[string]any{
		"Sites": rows, "Msg": q.Get("msg"), "Err": q.Get("err"), "Show": q.Get("show"),
		"HubVersion": version, "TunnelPort": portOf(w.h.cfg.TunnelListen), "HubLAN": w.h.lanNet.String(),
		"OS": runtime.GOOS, "Arch": runtime.GOARCH, "WebURL": w.h.webURL(),
		"FormName": q.Get("name"), "FormAgent": q.Get("agent"),
	})
}

// siteSave adds a site (orig empty) or changes an existing site's name/agent address.
func (w *webUI) siteSave(rw http.ResponseWriter, r *http.Request, _ *session) {
	orig := r.FormValue("orig")
	name := strings.TrimSpace(r.FormValue("name"))
	agent := strings.TrimSpace(r.FormValue("agent"))
	fail := func(m string) {
		v := url.Values{"err": {m}, "name": {name}, "agent": {agent}}
		http.Redirect(rw, r, "/sites?"+v.Encode(), http.StatusSeeOther)
	}
	if !siteNameRE.MatchString(name) {
		fail("Site names: letters, digits, space, dot, dash or underscore, up to 32 characters.")
		return
	}
	if _, _, err := net.SplitHostPort(agent); err != nil {
		agent = net.JoinHostPort(agent, portOf(w.h.cfg.TunnelListen))
	}
	host, _, _ := net.SplitHostPort(agent)
	ip := net.ParseIP(host).To4()
	if ip == nil {
		fail("Agent address must be the agent box's IPv4 address at that site (e.g. 10.3.0.14).")
		return
	}
	if w.h.lanNet.Contains(ip) {
		fail(fmt.Sprintf("%s is on the hub's own network (%s). An agent belongs on the remote site's network.", ip, w.h.lanNet))
		return
	}
	w.h.cfgMu.Lock()
	defer w.h.cfgMu.Unlock()
	var sites []Site
	found := orig == ""
	for _, st := range w.h.sites {
		site := st.cfg
		site.Endpoints = st.endpoints()
		if site.Endpoints == nil {
			site.Endpoints = []Endpoint{}
		}
		if site.Name == orig {
			site.Name, site.Agent, found = name, agent, true
		} else {
			if strings.EqualFold(site.Name, name) {
				fail(fmt.Sprintf("There is already a site called %s.", site.Name))
				return
			}
			if h2, _, _ := net.SplitHostPort(site.Agent); h2 == host {
				fail(fmt.Sprintf("%s is already the agent for %s.", host, site.Name))
				return
			}
		}
		sites = append(sites, site)
	}
	if !found {
		fail("That site no longer exists.")
		return
	}
	verb := "Changed"
	if orig == "" {
		k := make([]byte, 32)
		if _, err := randRead(k); err != nil {
			fail("Could not make a key: " + err.Error())
			return
		}
		sites = append(sites, Site{Name: name, Agent: agent, Key: hex.EncodeToString(k), Endpoints: []Endpoint{}})
		verb = "Added"
	}
	if err := updateConfigFile(w.h.cfgPath, "sites", sites); err != nil {
		fail("Could not save: " + err.Error())
		return
	}
	w.h.events.add(name, "Admin %s site %s (agent %s); restarting", strings.ToLower(verb), name, agent)
	msg := fmt.Sprintf("%s site %s.", verb, name)
	if orig == "" {
		msg += " Now run the install command below on the agent box at " + name + "."
	}
	w.restarting(rw, "/sites?show="+url.QueryEscape(name)+"&msg="+url.QueryEscape(msg), msg)
	restartSoon("site " + strings.ToLower(verb))
}

func (w *webUI) siteDelete(rw http.ResponseWriter, r *http.Request, _ *session) {
	w.editSites(rw, r, r.FormValue("site"), "Removed site %s. Its agent will stop working; uninstall it there with: curl -fsSL https://raw.githubusercontent.com/adresner/roon-site-bridge/main/install.sh | sudo sh -s uninstall",
		func(sites []Site, i int) []Site { return append(sites[:i], sites[i+1:]...) })
}

func (w *webUI) siteRotate(rw http.ResponseWriter, r *http.Request, _ *session) {
	w.editSites(rw, r, r.FormValue("site"), "New key for %s. The agent can't connect until you re-run its install command (below).",
		func(sites []Site, i int) []Site {
			k := make([]byte, 32)
			randRead(k)
			sites[i].Key = hex.EncodeToString(k)
			return sites
		})
}

func (w *webUI) editSites(rw http.ResponseWriter, r *http.Request, name, msgf string, fn func([]Site, int) []Site) {
	w.h.cfgMu.Lock()
	defer w.h.cfgMu.Unlock()
	var sites []Site
	idx := -1
	for i, st := range w.h.sites {
		site := st.cfg
		site.Endpoints = st.endpoints()
		if site.Endpoints == nil {
			site.Endpoints = []Endpoint{}
		}
		if site.Name == name {
			idx = i
		}
		sites = append(sites, site)
	}
	if idx < 0 {
		http.Redirect(rw, r, "/sites?err="+url.QueryEscape("That site no longer exists."), http.StatusSeeOther)
		return
	}
	sites = fn(sites, idx)
	if sites == nil {
		sites = []Site{}
	}
	if err := updateConfigFile(w.h.cfgPath, "sites", sites); err != nil {
		http.Redirect(rw, r, "/sites?err="+url.QueryEscape("Could not save: "+err.Error()), http.StatusSeeOther)
		return
	}
	msg := fmt.Sprintf(msgf, name)
	w.h.events.add(name, "Admin: %s", msg)
	w.restarting(rw, "/sites?show="+url.QueryEscape(name)+"&msg="+url.QueryEscape(msg), msg)
	restartSoon("sites changed")
}

// --- agent install (no login: the URL carries a per-site token derived from the site key) ---

func (w *webUI) agentSite(rw http.ResponseWriter, r *http.Request) *siteState {
	st := w.site(r.PathValue("site"))
	if st == nil || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(installToken(st.key))) != 1 {
		http.Error(rw, "unknown site or bad token (copy the command again from Sites)", http.StatusForbidden)
		return nil
	}
	return st
}

func (w *webUI) agentConfig(rw http.ResponseWriter, r *http.Request) {
	st := w.agentSite(rw, r)
	if st == nil {
		return
	}
	iface := r.URL.Query().Get("iface")
	if iface == "" {
		iface = defaultIfaceName()
	}
	_, port, _ := net.SplitHostPort(w.h.cfg.TunnelListen)
	cfg := map[string]any{"role": "agent", "site": st.cfg.Name, "interface": iface, "tunnel_listen": ":" + portOf(st.cfg.Agent),
		"hub": net.JoinHostPort(w.h.hubAddrForAgents(), port), "key": st.cfg.Key}
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	b, _ := json.MarshalIndent(cfg, "", "  ")
	rw.Write(append(b, '\n'))
	w.h.events.add(st.cfg.Name, "Agent config for %s downloaded by %s", st.cfg.Name, clientIP(r))
}

// agentBinaryGz serves the running binary, gzip-compressed (about a third of the size).
func (w *webUI) agentBinaryGz(rw http.ResponseWriter, r *http.Request) {
	if w.agentSite(rw, r) == nil {
		return
	}
	if err := image.load(); err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/gzip")
	rw.Header().Set("X-Binary-SHA256", image.sha)
	http.ServeContent(rw, r, "roon-site-bridge.gz", image.modAt, bytes.NewReader(image.gz))
}

func (w *webUI) agentBinary(rw http.ResponseWriter, r *http.Request) {
	if w.agentSite(rw, r) == nil {
		return
	}
	exe, err := selfExecutablePath()
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(rw, r, exe) // the running binary, matching the reported version
}

var installTmpl = template.Must(template.New("install").Parse(`#!/bin/sh
# Roon Site Bridge agent installer for site "{{.Site}}" (served by the hub; re-run to update).
set -eu
HUB='{{.Hub}}'
SITE='{{.SitePath}}'
TOKEN='{{.Token}}'
AGENT_IP='{{.AgentIP}}'
DIR=/opt/roon-site-bridge

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\033[31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: put sudo before sh at the end of the command (… | sudo sh)"
# fetch URL FILE: curl or wget, whichever this box has.
if command -v curl >/dev/null; then fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null; then fetch() { wget -q "$1" -O "$2"; }
else die "needs curl or wget"; fi

case "$(uname -s)" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  *) die "unsupported OS $(uname -s): builds exist for Linux and macOS" ;;
esac

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7*|armv8l)
    [ "$OS" = linux ] || die "unsupported CPU $(uname -m) on $OS"
    ARCH=arm ;;
  *) die "unsupported CPU $(uname -m): builds exist for x86_64, arm64 and Linux armv7" ;;
esac

if [ "$OS" = linux ]; then
  command -v systemctl >/dev/null || die "this installer needs systemd"
  IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  [ -n "$IFACE" ] || die "no default route; which network interface faces the LAN?"
  if ! ip -4 addr show dev "$IFACE" | grep -q "inet $AGENT_IP/"; then
    say "WARNING: this box's $IFACE doesn't have $AGENT_IP, the agent address the hub expects."
    say "         The hub only accepts this agent from $AGENT_IP. Fix it under Sites if needed."
  fi
  check_sha() { sha256sum -c - >/dev/null; }
else
  IFACE=$(/sbin/route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')
  [ -n "$IFACE" ] || die "no default route; which network interface faces the LAN?"
  if ! /sbin/ifconfig "$IFACE" 2>/dev/null | grep -q "inet $AGENT_IP "; then
    say "WARNING: this Mac's $IFACE doesn't have $AGENT_IP, the agent address the hub expects."
    say "         The hub only accepts this agent from $AGENT_IP. Fix it under Sites if needed."
  fi
  check_sha() { shasum -a 256 -c - >/dev/null; }
fi

mkdir -p "$DIR"
if [ "$OS" != '{{.OS}}' ] || [ "$ARCH" != '{{.Arch}}' ]; then
  # The hub runs on a different OS or CPU: fetch this machine's build of the hub's version
  # from GitHub Releases and check it against SHA256SUMS.
  REL=$ARCH; [ "$ARCH" = arm ] && REL=armv7
  NAME="roon-site-bridge-$OS-$REL.tar.gz"
  say "This machine is $OS/$REL, the hub is {{.OS}}/{{.Arch}}: downloading v{{.Version}} from GitHub"
  T=$(mktemp -d)
  fetch "{{.ReleaseBase}}/v{{.Version}}/$NAME" "$T/$NAME" || die "couldn't download $NAME for v{{.Version}} from GitHub (does this box have internet access? is v{{.Version}} a released version?)"
  fetch "{{.ReleaseBase}}/v{{.Version}}/SHA256SUMS" "$T/SHA256SUMS" || die "couldn't download SHA256SUMS from GitHub"
  (cd "$T" && grep " $NAME\$" SHA256SUMS | check_sha) || die "checksum of $NAME doesn't match SHA256SUMS"
  tar -xzf "$T/$NAME" -C "$T" roon-site-bridge
  mv "$T/roon-site-bridge" "$DIR/roon-site-bridge.new"
  rm -rf "$T"
elif command -v gunzip >/dev/null; then
  say "Downloading roon-site-bridge from $HUB"
  fetch "$HUB/agent/$SITE/bin.gz?t=$TOKEN" "$DIR/roon-site-bridge.new.gz"
  gunzip -f "$DIR/roon-site-bridge.new.gz"
else
  say "Downloading roon-site-bridge from $HUB"
  fetch "$HUB/agent/$SITE/bin?t=$TOKEN" "$DIR/roon-site-bridge.new"
fi
chmod 755 "$DIR/roon-site-bridge.new"
"$DIR/roon-site-bridge.new" version >/dev/null || die "downloaded binary doesn't run"
[ -f "$DIR/roon-site-bridge" ] && cp "$DIR/roon-site-bridge" "$DIR/roon-site-bridge.prev"
mv "$DIR/roon-site-bridge.new" "$DIR/roon-site-bridge"

say "Writing config (interface $IFACE)"
umask 077
fetch "$HUB/agent/$SITE/config.json?t=$TOKEN&iface=$IFACE" "$DIR/config.json.new"
[ -f "$DIR/config.json" ] && cp "$DIR/config.json" "$DIR/config.json.prev"
mv "$DIR/config.json.new" "$DIR/config.json"

if [ "$OS" = linux ]; then
  say "Installing systemd service"
  cat > /etc/systemd/system/roon-site-bridge.service <<'UNIT'
{{.Unit}}UNIT
  systemctl daemon-reload
  systemctl enable roon-site-bridge >/dev/null 2>&1
  systemctl restart roon-site-bridge
  sleep 2
  systemctl is-active --quiet roon-site-bridge || { journalctl -u roon-site-bridge -n 20 --no-pager; die "service failed to start"; }
else
  say "Installing launchd daemon"
  cat > /Library/LaunchDaemons/com.roon-site-bridge.plist <<'PLISTEOF'
{{.Plist}}PLISTEOF
  chown root:wheel /Library/LaunchDaemons/com.roon-site-bridge.plist
  chmod 644 /Library/LaunchDaemons/com.roon-site-bridge.plist
  launchctl bootout system/com.roon-site-bridge 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/com.roon-site-bridge.plist
  launchctl kickstart -k system/com.roon-site-bridge
  sleep 2
  launchctl print system/com.roon-site-bridge 2>/dev/null | grep -q "state = running" || { tail -n 20 /var/log/roon-site-bridge.log 2>/dev/null || true; die "service failed to start"; }
fi
say "Done: agent v$("$DIR/roon-site-bridge" version) for site {{.Site}} is running. Check the hub's web admin."
say "Previous version (if any) kept as $DIR/roon-site-bridge.prev"
`))

func (w *webUI) agentInstall(rw http.ResponseWriter, r *http.Request) {
	st := w.agentSite(rw, r)
	if st == nil {
		return
	}
	host, _, _ := net.SplitHostPort(st.cfg.Agent)
	rw.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	installTmpl.Execute(rw, map[string]string{
		"Site": st.cfg.Name, "SitePath": url.PathEscape(st.cfg.Name), "Hub": w.h.webURL(), "Token": installToken(st.key),
		"AgentIP": host, "OS": runtime.GOOS, "Arch": runtime.GOARCH, "Unit": serviceUnit, "Plist": launchdPlist, "Version": version, "ReleaseBase": releaseBase,
	})
	w.h.events.add(st.cfg.Name, "Agent installer for %s fetched by %s", st.cfg.Name, clientIP(r))
}

func randRead(b []byte) (int, error) { return rand.Read(b) }

func urlPathEscape(s string) string { return url.PathEscape(s) }
