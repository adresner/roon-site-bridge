package main

import (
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

// The hub serves its own *running* binary (/proc/self/exe), so what it offers always matches
// the version it reports, even if a newer file was already copied over it on disk.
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
		raw, err := os.ReadFile("/proc/self/exe")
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
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
	URL     string `json:"url"`
}

func (h *Hub) offerFor(s *siteState) *updateOffer {
	if h.cfg.AgentAutoUpdate != nil && !*h.cfg.AgentAutoUpdate {
		return nil
	}
	if image.load() != nil {
		return nil
	}
	return &updateOffer{Version: version, Arch: runtime.GOARCH, SHA256: image.sha,
		URL: fmt.Sprintf("%s/agent/%s/bin.gz?t=%s", h.webURL(), urlPathEscape(s.cfg.Name), installToken(s.key))}
}

// --- agent side ---

func (a *Agent) maybeUpdate(o *updateOffer) {
	if o == nil || !versionLess(version, o.Version) {
		return
	}
	if o.Arch != runtime.GOARCH {
		a.setUpdateStatus(fmt.Sprintf("hub offers v%s for %s; this agent is %s, update it by hand", o.Version, o.Arch, runtime.GOARCH))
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
	a.logf("updating v%s -> v%s from the hub", version, o.Version)
	a.setUpdateStatus("downloading v" + o.Version)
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
	tmp := exe + ".new"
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
	out, err := exec.Command(tmp, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != o.Version {
		os.Remove(tmp)
		return fmt.Errorf("new binary doesn't run correctly (%q, %v)", strings.TrimSpace(string(out)), err)
	}
	if old, err := os.ReadFile(exe); err == nil {
		os.WriteFile(exe+".prev", old, 0o755)
	}
	if err := os.Rename(tmp, exe); err != nil {
		return err
	}
	a.logf("updated to v%s; restarting (previous version kept as %s.prev)", o.Version, filepath.Base(exe))
	time.Sleep(500 * time.Millisecond)
	os.Exit(0)
	return nil
}
