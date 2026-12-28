package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// --- hub side: the binary agents install and update from ---

// The hub serves its own *running* binary, so what it offers always matches the version it
// reports (on Linux via /proc/self/exe, even if a newer file was already copied over it on disk).
type selfImage struct {
	once   sync.Once
	gz     []byte
	sha    string // of the uncompressed binary
	err    error
	modAt  time.Time
	rawLen int
}

var image selfImage

func (s *selfImage) load() error {
	s.once.Do(func() {
		exe, err := selfExecutablePath()
		if err != nil {
			s.err = err
			return
		}
		raw, err := os.ReadFile(exe)
		if err != nil {
			s.err = err
			return
		}
		sum := sha256.Sum256(raw)
		s.sha, s.rawLen, s.modAt = hex.EncodeToString(sum[:]), len(raw), time.Now()
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		zw.Write(raw)
		zw.Close()
		s.gz = b.Bytes()
		log.Printf("[hub] agent image ready: %s, %d KB (%d KB compressed)", version, len(raw)>>10, len(s.gz)>>10)
	})
	return s.err
}

// updateOffer is sent to agents with their config.
type updateOffer struct {
	Version string `json:"version"`
	OS      string `json:"os,omitempty"` // omitted by older Linux-only hubs -> treated as "linux"
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	URL     string `json:"url"`
}

func (o *updateOffer) matchesLocal(goos, goarch string) bool {
	offerOS := o.OS
	if offerOS == "" {
		offerOS = "linux"
	}
	return offerOS == goos && o.Arch == goarch
}

func (h *Hub) offerFor(s *siteState) *updateOffer {
	if h.cfg.AgentAutoUpdate != nil && !*h.cfg.AgentAutoUpdate {
		return nil
	}
	if image.load() != nil {
		return nil
	}
	return &updateOffer{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, SHA256: image.sha,
		URL: fmt.Sprintf("%s/agent/%s/bin.gz?t=%s", h.webURL(), urlPathEscape(s.cfg.Name), installToken(s.key))}
}

// --- agent side ---

func (a *Agent) maybeUpdate(o *updateOffer) {
	if o == nil || !versionLess(version, o.Version) {
		return
	}
	a.mu.Lock()
	if a.updating || time.Since(a.lastUpdateTry) < 20*time.Minute {
		a.mu.Unlock()
		return
	}
	a.updating, a.lastUpdateTry = true, time.Now()
	a.mu.Unlock()
	go func() {
		err := a.selfUpdate(o)
		a.mu.Lock()
		a.updating = false
		a.mu.Unlock()
		if err != nil {
			a.logf("self-update to v%s failed: %v (will retry in 20 min)", o.Version, err)
			a.setUpdateStatus(fmt.Sprintf("update to v%s failed: %v", o.Version, err))
		}
	}()
}

func (a *Agent) setUpdateStatus(s string) {
	a.mu.Lock()
	a.updateStatus = s
	a.mu.Unlock()
}

// selfUpdate downloads the hub's binary in the background (discovery keeps working), checks
// its SHA-256 and that it runs, keeps the current binary as .prev, swaps, and exits so
// systemd (Restart=always) starts the new version.
func (a *Agent) selfUpdate(o *updateOffer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	tmp := exe + ".new"
	a.setUpdateStatus("downloading v" + o.Version)
	if !o.matchesLocal(runtime.GOOS, runtime.GOARCH) {
		// The hub runs on a different OS or CPU (e.g. a Linux hub and a macOS/Pi agent): get
		// this agent's build of the same version from GitHub Releases instead.
		offerOS := o.OS
		if offerOS == "" {
			offerOS = "linux"
		}
		a.logf("updating v%s -> v%s from GitHub Releases (hub is %s/%s, this agent is %s/%s)",
			version, o.Version, offerOS, o.Arch, runtime.GOOS, runtime.GOARCH)
		bin, err := fetchRelease(o.Version, runtime.GOOS, releaseArch())
		if err != nil {
			return err
		}
		if err := os.WriteFile(tmp, bin, 0o755); err != nil {
			return err
		}
		return a.swapIn(exe, tmp, o.Version)
	}
	a.logf("updating v%s -> v%s from the hub", version, o.Version)
	cl := http.Client{Timeout: 45 * time.Minute}
	resp, err := cl.Get(o.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("hub said %s", resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hsum := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, hsum), io.LimitReader(zr, 200<<20))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if hex.EncodeToString(hsum.Sum(nil)) != o.SHA256 {
		os.Remove(tmp)
		return fmt.Errorf("checksum mismatch")
	}
	return a.swapIn(exe, tmp, o.Version)
}

// swapIn checks that the downloaded binary runs and reports the expected version, keeps the
// current one as .prev, moves the new one into place and exits (systemd restarts us).
func (a *Agent) swapIn(exe, tmp, want string) error {
	out, err := exec.Command(tmp, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != want {
		os.Remove(tmp)
		return fmt.Errorf("new binary doesn't run correctly (%q, %v)", strings.TrimSpace(string(out)), err)
	}
	if old, err := os.ReadFile(exe); err == nil {
		os.WriteFile(exe+".prev", old, 0o755)
	}
	if err := os.Rename(tmp, exe); err != nil {
		return err
	}
	a.logf("updated to v%s; restarting (previous version kept as %s.prev)", want, filepath.Base(exe))
	time.Sleep(500 * time.Millisecond)
	os.Exit(0)
	return nil
}

// --- GitHub Releases (for agents on a different CPU than the hub) ---

const releaseBase = "https://github.com/adresner/roon-site-bridge/releases/download"

// releaseArch is this build's name in release file names (amd64, arm64, armv7).
func releaseArch() string {
	if runtime.GOARCH == "arm" {
		return "armv7"
	}
	return runtime.GOARCH
}

// fetchRelease downloads v<ver> for goos/arch from GitHub Releases, checks the tarball against
// the release's SHA256SUMS and returns the roon-site-bridge binary from it.
func fetchRelease(ver, goos, arch string) ([]byte, error) {
	cl := http.Client{Timeout: 45 * time.Minute}
	get := func(name string) ([]byte, error) {
		resp, err := cl.Get(fmt.Sprintf("%s/v%s/%s", releaseBase, ver, name))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("GitHub release v%s: %s: %s (is that version released?)", ver, name, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	}
	name := fmt.Sprintf("roon-site-bridge-%s-%s.tar.gz", goos, arch)
	sums, err := get("SHA256SUMS")
	if err != nil {
		return nil, err
	}
	tgz, err := get(name)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(tgz)
	if !sumsList(sums, name, hex.EncodeToString(sum[:])) {
		return nil, fmt.Errorf("%s: checksum doesn't match SHA256SUMS", name)
	}
	zr, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err != nil {
			return nil, fmt.Errorf("%s: no roon-site-bridge binary inside (%v)", name, err)
		}
		if filepath.Base(h.Name) == "roon-site-bridge" && h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 200<<20))
		}
	}
}

// sumsList reports whether a sha256sum-format list has hash for name.
func sumsList(sums []byte, name, hash string) bool {
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && strings.EqualFold(f[0], hash) {
			return true
		}
	}
	return false
}
