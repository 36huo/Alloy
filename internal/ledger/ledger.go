package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"alloy/internal/model"
)

// MaxCounterValue caps both individual counter entries and aggregate sums
// (1 EiB). Real traffic is far below this, and the cap keeps uint64/int64
// arithmetic well away from overflow.
const MaxCounterValue uint64 = 1 << 60

// MaxEntriesPerOrigin bounds how many distinct ledger keys one node origin can
// hold, limiting memory/state growth from excessive cycles or users.
const MaxEntriesPerOrigin = 50000

func saturatingAdd(a, b uint64) uint64 {
	if a >= MaxCounterValue || b >= MaxCounterValue-a {
		return MaxCounterValue
	}
	return a + b
}

func validCycle(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	t, err := time.Parse("20060102", s)
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if t.Before(today.AddDate(0, 0, -180)) || t.After(today.AddDate(0, 0, 31)) {
		return false
	}
	return true
}

func countByOrigin(entries map[Key]model.CounterEntry) map[int64]int {
	counts := make(map[int64]int)
	for k := range entries {
		counts[k.OriginID]++
	}
	return counts
}

// IsValidEntry reports whether a ledger entry is structurally valid and
// within safe numeric bounds. Entries from peers/controllers are filtered
// through this before merging.
func IsValidEntry(e model.CounterEntry) bool {
	if e.OriginID <= 0 || e.UserID <= 0 {
		return false
	}
	switch e.Protocol {
	case "reality", "shadowsocks":
	default:
		return false
	}
	if !validCycle(e.Cycle) {
		return false
	}
	if len(e.Epoch) == 0 || len(e.Epoch) > 128 || strings.ContainsAny(e.Epoch, " \t\r\n") {
		return false
	}
	if e.Uplink > MaxCounterValue || e.Downlink > MaxCounterValue {
		return false
	}
	return true
}

type Key struct {
	OriginID int64
	Epoch    string
	UserID   int64
	Cycle    string
	Protocol string
}

func keyOf(e model.CounterEntry) Key {
	return Key{e.OriginID, e.Epoch, e.UserID, e.Cycle, e.Protocol}
}

// Ledger is a state-based G-Counter CRDT: entries are monotonic counters keyed by
// (origin node, epoch, user, cycle, protocol). Merging takes the max per key.
type Ledger struct {
	mu      sync.RWMutex
	entries map[Key]model.CounterEntry
}

func New() *Ledger {
	return &Ledger{entries: map[Key]model.CounterEntry{}}
}

func (l *Ledger) Load(entries []model.CounterEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := countByOrigin(l.entries)
	for _, e := range entries {
		if !IsValidEntry(e) {
			continue
		}
		k := keyOf(e)
		cur, ok := l.entries[k]
		if !ok && counts[e.OriginID] >= MaxEntriesPerOrigin {
			continue
		}
		if !ok || e.Uplink > cur.Uplink || e.Downlink > cur.Downlink {
			if !ok {
				l.entries[k] = e
				counts[e.OriginID]++
			} else {
				if e.Uplink > cur.Uplink {
					cur.Uplink = e.Uplink
				}
				if e.Downlink > cur.Downlink {
					cur.Downlink = e.Downlink
				}
				l.entries[k] = cur
			}
		}
	}
}

// Merge combines entries using per-key max. Returns true if anything changed.
func (l *Ledger) Merge(entries []model.CounterEntry) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	counts := countByOrigin(l.entries)
	for _, e := range entries {
		if !IsValidEntry(e) {
			continue
		}
		k := keyOf(e)
		cur, ok := l.entries[k]
		if !ok {
			if counts[e.OriginID] >= MaxEntriesPerOrigin {
				continue
			}
			l.entries[k] = e
			counts[e.OriginID]++
			changed = true
			continue
		}
		ne := cur
		if e.Uplink > ne.Uplink {
			ne.Uplink = e.Uplink
		}
		if e.Downlink > ne.Downlink {
			ne.Downlink = e.Downlink
		}
		if ne.Uplink != cur.Uplink || ne.Downlink != cur.Downlink {
			l.entries[k] = ne
			changed = true
		}
	}
	return changed
}

// AddDelta increments the local counter for the given key and returns the new entry.
func (l *Ledger) AddDelta(originID int64, epoch string, userID int64, cycle, protocol string, up, down uint64) model.CounterEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := Key{originID, epoch, userID, cycle, protocol}
	e, ok := l.entries[k]
	if !ok {
		e = model.CounterEntry{OriginID: originID, Epoch: epoch, UserID: userID, Cycle: cycle, Protocol: protocol}
	}
	e.Uplink = saturatingAdd(e.Uplink, up)
	e.Downlink = saturatingAdd(e.Downlink, down)
	l.entries[k] = e
	return e
}

func (l *Ledger) Snapshot() []model.CounterEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]model.CounterEntry, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.OriginID != b.OriginID {
			return a.OriginID < b.OriginID
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		if a.Cycle != b.Cycle {
			return a.Cycle < b.Cycle
		}
		if a.UserID != b.UserID {
			return a.UserID < b.UserID
		}
		return a.Protocol < b.Protocol
	})
	return out
}

func (l *Ledger) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.entries)
}

// SumUserCycle returns the merged total usage for a user in a cycle, across all origins and epochs.
func (l *Ledger) SumUserCycle(userID int64, cycle string) (up, down uint64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.entries {
		if e.UserID == userID && e.Cycle == cycle {
			up = saturatingAdd(up, e.Uplink)
			down = saturatingAdd(down, e.Downlink)
		}
	}
	return
}

func (l *Ledger) SumUserCycleProtocol(userID int64, cycle string) map[string]model.UserUsage {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := map[string]model.UserUsage{}
	for _, e := range l.entries {
		if e.UserID == userID && e.Cycle == cycle {
			u := out[e.Protocol]
			u.Uplink = saturatingInt64(u.Uplink, e.Uplink)
			u.Downlink = saturatingInt64(u.Downlink, e.Downlink)
			out[e.Protocol] = u
		}
	}
	return out
}

func (l *Ledger) OwnEntries(originID int64, epoch string) []model.CounterEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]model.CounterEntry, 0)
	for _, e := range l.entries {
		if e.OriginID == originID && e.Epoch == epoch {
			out = append(out, e)
		}
	}
	return out
}

// ByOrigin returns all entries originating from the given node.
func (l *Ledger) ByOrigin(originID int64) []model.CounterEntry {
	snap := l.Snapshot()
	out := make([]model.CounterEntry, 0)
	for _, e := range snap {
		if e.OriginID == originID {
			out = append(out, e)
		}
	}
	return out
}

// PruneBefore removes entries whose cycle key sorts before cutoff (YYYYMMDD).
func (l *Ledger) PruneBefore(cutoff string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	removed := 0
	for k, e := range l.entries {
		if e.Cycle < cutoff {
			delete(l.entries, k)
			removed++
		}
	}
	return removed
}

// SumUserCycleByNode returns user usage for a cycle grouped by origin node ID and protocol.
func (l *Ledger) SumUserCycleByNode(userID int64, cycle string) map[int64]map[string]model.UserUsage {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := map[int64]map[string]model.UserUsage{}
	for _, e := range l.entries {
		if e.UserID != userID || e.Cycle != cycle {
			continue
		}
		if out[e.OriginID] == nil {
			out[e.OriginID] = map[string]model.UserUsage{}
		}
		u := out[e.OriginID][e.Protocol]
		u.Uplink = saturatingInt64(u.Uplink, e.Uplink)
		u.Downlink = saturatingInt64(u.Downlink, e.Downlink)
		out[e.OriginID][e.Protocol] = u
	}
	return out
}

func saturatingInt64(cur int64, add uint64) int64 {
	if cur < 0 {
		cur = 0
	}
	v := uint64(cur)
	if v >= MaxCounterValue || add >= MaxCounterValue-v {
		return int64(MaxCounterValue)
	}
	return int64(v + add)
}

// DigestEntries returns a deterministic digest of a set of ledger entries.
func DigestEntries(entries []model.CounterEntry) string {
	cp := append([]model.CounterEntry(nil), entries...)
	sort.Slice(cp, func(i, j int) bool {
		a, b := cp[i], cp[j]
		if a.OriginID != b.OriginID {
			return a.OriginID < b.OriginID
		}
		if a.Epoch != b.Epoch {
			return a.Epoch < b.Epoch
		}
		if a.UserID != b.UserID {
			return a.UserID < b.UserID
		}
		if a.Cycle != b.Cycle {
			return a.Cycle < b.Cycle
		}
		return a.Protocol < b.Protocol
	})
	h := sha256.New()
	for _, e := range cp {
		fmt.Fprintf(h, "%d|%s|%d|%s|%s|%d|%d\n", e.OriginID, e.Epoch, e.UserID, e.Cycle, e.Protocol, e.Uplink, e.Downlink)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (l *Ledger) Digest() string {
	return DigestEntries(l.Snapshot())
}
