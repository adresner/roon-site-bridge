package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// updateConfigFile rewrites one top-level key of the JSON config file, keeping every other
// key exactly as it is. The previous file is kept in config-backups/ (last 30).
func updateConfigFile(path, key string, val any) error {
	return updateConfigFields(path, map[string]any{key: val})
}

// updateConfigFields rewrites several top-level keys at once (nil value = remove the key).
func updateConfigFields(path string, fields map[string]any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for key, val := range fields {
		if val == nil {
			delete(raw, key)
			continue
		}
		v, err := json.Marshal(val)
		if err != nil {
			return err
		}
		raw[key] = v
	}
	// Stable, readable output: re-indent with sorted keys.
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if _, err := LoadConfigBytes(out, path); err != nil {
		return fmt.Errorf("refusing to save an invalid config: %w", err)
	}
	dir := filepath.Join(filepath.Dir(path), "config-backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	bak := filepath.Join(dir, filepath.Base(path)+"."+time.Now().Format("20060102-150405.000"))
	if err := os.WriteFile(bak, b, 0o600); err != nil {
		return err
	}
	pruneBackups(dir, 30)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func pruneBackups(dir string, keep int) {
	m, _ := filepath.Glob(filepath.Join(dir, "*"))
	sort.Strings(m)
	for len(m) > keep {
		os.Remove(m[0])
		m = m[1:]
	}
}

// --- admin password (PBKDF2-SHA256) ---

const pbkdf2Iter = 600000

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%x$%x", pbkdf2Iter, salt, k), nil
}

func checkPassword(stored, pw string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err1 := strconv.Atoi(f[1])
	salt, err2 := hex.DecodeString(f[2])
	want, err3 := hex.DecodeString(f[3])
	if err1 != nil || err2 != nil || err3 != nil || iter < 1000 {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

// readPasswordHash reads admin_password_hash from the config file ("" if unset).
func readPasswordHash(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var v struct {
		H string `json:"admin_password_hash"`
	}
	json.Unmarshal(b, &v)
	return v.H
}

func randomPassword() string {
	const alpha = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 12)
	rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b[:4]) + "-" + string(b[4:8]) + "-" + string(b[8:])
}
