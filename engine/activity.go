package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// maxActivity bounds the in-memory ring of recent proxy activity entries that
// the panel's Monitor tab renders. Older entries fall off as new ones arrive.
const maxActivity = 1000

// maxActivityAgeMs defines the maximum retention window for completed activity
// entries (5 minutes). The window only fills while portal monitoring is
// enabled; disabling it clears the ring immediately, so no traffic history is
// kept on the engine beyond what an operator is currently watching.
const maxActivityAgeMs = 5 * 60 * 1000

// ActivityEntry is one proxied request/connection: who connected, which account
// authenticated, destination, protocol/method, gateway, verdict/reason, and byte counters.
type ActivityEntry struct {
	ID         uint64 `json:"id"`
	Client     string `json:"client"`
	Account    string `json:"account"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Method     string `json:"method,omitempty"`
	Target     string `json:"target,omitempty"`
	Filter     string `json:"filter,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Status     int    `json:"status,omitempty"`
	Blocked    bool   `json:"blocked"`
	Failed     bool   `json:"failed,omitempty"`
	Active     bool   `json:"active"`
	StartedAt  int64  `json:"startedAt"`
	DurationMs int64  `json:"durationMs"`
	BytesIn    int64  `json:"bytesIn"`
	BytesOut   int64  `json:"bytesOut"`
}

type ActivityMeta struct {
	Client  string
	Account string
	Host    string
	Port    int
	Proto   string
	Method  string
	Target  string
	Filter  string
	Gateway string
	Reason  string
	Status  int
}

type activityLog struct {
	mu      sync.Mutex
	nextID  uint64
	entries []*liveActivity // oldest first

	// monitorUntil is the deadline (unix ms) for per-request activity capture.
	// The panel extends it while someone is signed in and watching the
	// dashboard/monitor; when it lapses the engine stops recording rows, which
	// keeps an idle proxy from accumulating data nobody looks at. Counters for
	// the dashboard tiles keep running regardless.
	monitorUntil atomic.Int64
}

func newActivityLog() *activityLog {
	l := &activityLog{entries: make([]*liveActivity, 0, 256)}
	// Capture is on by default so a freshly started engine feeds the panel
	// immediately; the panel turns it off again when the portal goes idle.
	l.monitorUntil.Store(time.Now().Add(24 * time.Hour).UnixMilli())
	return l
}

// SetMonitorTTL extends or stops activity capture. A non-positive ttl stops
// capture now and clears the ring: the operator asked for "last 5 minutes or
// nothing", not a stale backlog.
func (l *activityLog) SetMonitorTTL(d time.Duration) {
	if d <= 0 {
		l.monitorUntil.Store(0)
		l.Clear()
		return
	}
	l.monitorUntil.Store(time.Now().Add(d).UnixMilli())
}

func (l *activityLog) Monitoring() bool {
	return time.Now().UnixMilli() < l.monitorUntil.Load()
}

// liveActivity holds atomic byte counters and completion timestamps for a
// tracked connection plus a pointer to its immutable metadata.
type liveActivity struct {
	entry   *ActivityEntry
	in      atomic.Int64
	out     atomic.Int64
	status  atomic.Int64
	endedAt atomic.Int64
	active  atomic.Bool
}

func (l *activityLog) push(entry *ActivityEntry) *liveActivity {
	now := time.Now().UnixMilli()
	if !l.Monitoring() {
		// Capture is off: return an untracked handle so byte counters and the
		// finish hook still work, but keep nothing in the ring.
		entry.ID = 0
		entry.StartedAt = now
		la := &liveActivity{entry: entry}
		la.active.Store(entry.Active)
		la.status.Store(int64(entry.Status))
		if !entry.Active {
			la.endedAt.Store(now)
		}
		return la
	}
	l.mu.Lock()
	l.nextID++
	entry.ID = l.nextID
	entry.StartedAt = now
	la := &liveActivity{entry: entry}
	la.active.Store(entry.Active)
	la.status.Store(int64(entry.Status))
	if !entry.Active {
		la.endedAt.Store(now)
	}
	l.entries = append(l.entries, la)
	// Prune completed entries older than the retention window
	cutoff := now - maxActivityAgeMs
	trimmed := make([]*liveActivity, 0, len(l.entries))
	for _, it := range l.entries {
		if it.active.Load() {
			trimmed = append(trimmed, it)
			continue
		}
		ended := it.endedAt.Load()
		if ended == 0 || ended >= cutoff {
			trimmed = append(trimmed, it)
		}
	}
	if len(trimmed) > maxActivity {
		trimmed = trimmed[len(trimmed)-maxActivity:]
	}
	l.entries = trimmed
	l.mu.Unlock()
	return la
}

// BeginDetailed tracks a live (allowed) connection with full route/filter context.
func (l *activityLog) BeginDetailed(m ActivityMeta) *liveActivity {
	status := m.Status
	if status == 0 {
		status = 200
	}
	reason := m.Reason
	if reason == "" {
		reason = "allowed"
	}
	return l.push(&ActivityEntry{
		Client:  m.Client,
		Account: m.Account,
		Host:    m.Host,
		Port:    m.Port,
		Proto:   m.Proto,
		Method:  m.Method,
		Target:  m.Target,
		Filter:  m.Filter,
		Gateway: m.Gateway,
		Reason:  reason,
		Status:  status,
		Active:  true,
	})
}

// Begin keeps compatibility with concise callers.
func (l *activityLog) Begin(client, account, host string, port int, proto string) *liveActivity {
	return l.BeginDetailed(ActivityMeta{
		Client:  client,
		Account: account,
		Host:    host,
		Port:    port,
		Proto:   proto,
	})
}

// BlockedDetailed records a denied request with filter/reason/status details.
func (l *activityLog) BlockedDetailed(m ActivityMeta) {
	status := m.Status
	if status == 0 {
		status = 403
	}
	reason := m.Reason
	if reason == "" {
		reason = "blocked"
	}
	l.push(&ActivityEntry{
		Client:  m.Client,
		Account: m.Account,
		Host:    m.Host,
		Port:    m.Port,
		Proto:   m.Proto,
		Method:  m.Method,
		Target:  m.Target,
		Filter:  m.Filter,
		Gateway: m.Gateway,
		Reason:  reason,
		Status:  status,
		Blocked: true,
	})
}

// Blocked records a denied request.
func (l *activityLog) Blocked(client, account, host string, port int, proto string) {
	l.BlockedDetailed(ActivityMeta{
		Client:  client,
		Account: account,
		Host:    host,
		Port:    port,
		Proto:   proto,
	})
}

// FailedDetailed records an allowed request whose upstream/gateway dial failed.
func (l *activityLog) FailedDetailed(m ActivityMeta) {
	status := m.Status
	if status == 0 {
		status = 502
	}
	reason := m.Reason
	if reason == "" {
		reason = "dial_failed"
	}
	l.push(&ActivityEntry{
		Client:  m.Client,
		Account: m.Account,
		Host:    m.Host,
		Port:    m.Port,
		Proto:   m.Proto,
		Method:  m.Method,
		Target:  m.Target,
		Filter:  m.Filter,
		Gateway: m.Gateway,
		Reason:  reason,
		Status:  status,
		Failed:  true,
	})
}

// Clear empties the in-memory activity ring buffer.
func (l *activityLog) Clear() {
	l.mu.Lock()
	l.entries = make([]*liveActivity, 0, 256)
	l.mu.Unlock()
}

func (la *liveActivity) AddIn(n int64)  { la.in.Add(n) }
func (la *liveActivity) AddOut(n int64) { la.out.Add(n) }
func (la *liveActivity) SetStatus(code int) {
	if la != nil && code > 0 {
		la.status.Store(int64(code))
	}
}
func (la *liveActivity) Finish() {
	if la == nil {
		return
	}
	if la.active.Swap(false) {
		la.endedAt.Store(time.Now().UnixMilli())
	}
}

// Snapshot returns newest-first activity rows for the admin status payload.
func (l *activityLog) Snapshot() []ActivityEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UnixMilli()
	cutoff := now - maxActivityAgeMs
	out := make([]ActivityEntry, 0, len(l.entries))
	for i := len(l.entries) - 1; i >= 0; i-- {
		la := l.entries[i]
		active := la.active.Load()
		end := la.endedAt.Load()
		if !active && end > 0 && end < cutoff {
			continue // Discard finished connections older than the retention window
		}
		row := *la.entry
		row.BytesIn = la.in.Load()
		row.BytesOut = la.out.Load()
		row.Active = active
		if st := int(la.status.Load()); st > 0 {
			row.Status = st
		}
		if row.Active || end <= 0 {
			if now > row.StartedAt {
				row.DurationMs = now - row.StartedAt
			}
		} else if end > row.StartedAt {
			row.DurationMs = end - row.StartedAt
		}
		out = append(out, row)
	}
	return out
}
