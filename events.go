package main

import (
	"fmt"
	"sync"
	"time"
)

// eventLog is the in-memory activity feed shown in the web admin.
type eventLog struct {
	mu    sync.Mutex
	max   int
	items []event
	last  map[string]time.Time
}

type event struct {
	Time time.Time
	Site string
	Text string
}

func newEventLog(max int) *eventLog {
	return &eventLog{max: max, last: map[string]time.Time{}}
}

func (l *eventLog) add(site, f string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items = append(l.items, event{time.Now(), site, fmt.Sprintf(f, v...)})
	if len(l.items) > l.max {
		l.items = l.items[len(l.items)-l.max:]
	}
}

// addThrottled records an event at most once per interval for the same key.
func (l *eventLog) addThrottled(key string, every time.Duration, site, f string, v ...any) {
	l.mu.Lock()
	if t, ok := l.last[key]; ok && time.Since(t) < every {
		l.mu.Unlock()
		return
	}
	l.last[key] = time.Now()
	l.mu.Unlock()
	l.add(site, f, v...)
}

// recent returns events newest first.
func (l *eventLog) recent(n int) []event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []event
	for i := len(l.items) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.items[i])
	}
	return out
}

func protoLabel(p string) string {
	switch p {
	case "raat":
		return "Roon Ready"
	case "sonos":
		return "Sonos"
	case "airplay":
		return "AirPlay"
	}
	return p
}
