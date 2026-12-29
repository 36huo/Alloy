package ledger

import (
	"testing"
	"time"

	"alloy/internal/model"
)

func recentCycle(daysAgo int) string {
	return time.Now().UTC().AddDate(0, 0, -daysAgo).Format("20060102")
}

var (
	cycleA = recentCycle(20)
	cycleB = recentCycle(10)
)

func TestMergeIsMaxPerKeyAndCommutative(t *testing.T) {
	a := New()
	b := New()
	a.AddDelta(1, "e1", 10, cycleA, "reality", 100, 200)
	b.AddDelta(1, "e1", 10, cycleA, "reality", 150, 100)
	b.AddDelta(2, "e2", 10, cycleA, "shadowsocks", 50, 60)
	if !a.Merge(b.Snapshot()) {
		t.Fatal("expected change")
	}
	up, down := a.SumUserCycle(10, cycleA)
	if up != 150+50 || down != 200+60 {
		t.Fatalf("unexpected sum up=%d down=%d", up, down)
	}
	// Merging the same snapshot again is idempotent.
	if a.Merge(b.Snapshot()) {
		t.Fatal("expected no change on idempotent merge")
	}
	// Merge a into b produces the same total.
	b.Merge(a.Snapshot())
	up2, down2 := b.SumUserCycle(10, cycleA)
	if up2 != up || down2 != down {
		t.Fatalf("views diverged: %d/%d vs %d/%d", up2, down2, up, down)
	}
}

func TestEpochsSumAndPrune(t *testing.T) {
	l := New()
	l.AddDelta(1, "e1", 7, cycleA, "shadowsocks", 10, 10)
	l.AddDelta(1, "e2", 7, cycleA, "shadowsocks", 5, 5)
	l.AddDelta(1, "e2", 7, cycleB, "shadowsocks", 99, 99)
	up, down := l.SumUserCycle(7, cycleA)
	if up != 15 || down != 15 {
		t.Fatalf("got %d/%d", up, down)
	}
	byProto := l.SumUserCycleProtocol(7, cycleA)
	if byProto["shadowsocks"].Uplink != 15 {
		t.Fatalf("proto sum: %+v", byProto)
	}
	if n := l.PruneBefore(cycleB); n != 2 {
		t.Fatalf("pruned %d entries, want 2", n)
	}
	up, _ = l.SumUserCycle(7, cycleA)
	if up != 0 {
		t.Fatal("old cycle not pruned")
	}
	if up, _ := l.SumUserCycle(7, cycleB); up != 99 {
		t.Fatal("new cycle should remain")
	}
}

func TestEmptyAndSnapshotOrder(t *testing.T) {
	l := New()
	l.Load([]model.CounterEntry{
		{OriginID: 2, Epoch: "a", UserID: 2, Cycle: cycleA, Protocol: "shadowsocks", Uplink: 5},
		{OriginID: 1, Epoch: "a", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: 3},
	})
	snap := l.Snapshot()
	if len(snap) != 2 || snap[0].OriginID != 1 || snap[1].OriginID != 2 {
		t.Fatalf("unexpected snapshot order: %+v", snap)
	}
}

func TestLedgerValidationAndOverflowSafety(t *testing.T) {
	invalid := []model.CounterEntry{
		{OriginID: 0, Epoch: "e1", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: 1},
		{OriginID: 1, Epoch: "e1", UserID: 0, Cycle: cycleA, Protocol: "reality", Uplink: 1},
		{OriginID: 1, Epoch: "e1", UserID: 1, Cycle: "2026-01-01", Protocol: "reality", Uplink: 1},
		{OriginID: 1, Epoch: "e1", UserID: 1, Cycle: cycleA, Protocol: "bogus", Uplink: 1},
		{OriginID: 1, Epoch: "e1", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: MaxCounterValue + 1},
		{OriginID: 1, Epoch: "", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: 1},
	}
	l := New()
	if l.Merge(invalid) {
		t.Fatal("invalid ledger entries should be ignored")
	}
	if l.Len() != 0 {
		t.Fatalf("expected empty ledger, got %d entries", l.Len())
	}
	// AddDelta saturates at the cap instead of wrapping.
	l.AddDelta(1, "e1", 1, cycleA, "reality", MaxCounterValue/2, MaxCounterValue/2)
	l.AddDelta(1, "e1", 1, cycleA, "reality", MaxCounterValue, MaxCounterValue)
	up, down := l.SumUserCycle(1, cycleA)
	if up != MaxCounterValue || down != MaxCounterValue {
		t.Fatalf("expected saturated counters, got up=%d down=%d", up, down)
	}
	// Sums across origins also saturate instead of overflowing to a small value.
	l2 := New()
	l2.AddDelta(1, "e1", 1, cycleA, "reality", MaxCounterValue, MaxCounterValue)
	l2.AddDelta(2, "e2", 1, cycleA, "reality", MaxCounterValue, MaxCounterValue)
	l2.Merge([]model.CounterEntry{{OriginID: 3, Epoch: "e3", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: MaxCounterValue, Downlink: MaxCounterValue}})
	up, down = l2.SumUserCycle(1, cycleA)
	if up != MaxCounterValue || down != MaxCounterValue {
		t.Fatalf("sum overflowed: up=%d down=%d", up, down)
	}
	if got := l2.SumUserCycleProtocol(1, cycleA)["reality"]; got.Uplink != int64(MaxCounterValue) || got.Downlink != int64(MaxCounterValue) {
		t.Fatalf("protocol sum overflowed: %+v", got)
	}
	if got := l2.SumUserCycleByNode(1, cycleA)[1]["reality"]; got.Uplink != int64(MaxCounterValue) {
		t.Fatalf("node sum overflowed: %+v", got)
	}
}

func TestEntryCycleWindow(t *testing.T) {
	base := model.CounterEntry{OriginID: 1, Epoch: "e1", UserID: 1, Cycle: cycleA, Protocol: "reality", Uplink: 1}
	if !IsValidEntry(base) {
		t.Fatal("recent cycle should be valid")
	}
	future := base
	future.Cycle = time.Now().UTC().AddDate(0, 0, 60).Format("20060102")
	if IsValidEntry(future) {
		t.Fatal("far future cycle should be rejected")
	}
	old := base
	old.Cycle = time.Now().UTC().AddDate(0, 0, -200).Format("20060102")
	if IsValidEntry(old) {
		t.Fatal("too old cycle should be rejected")
	}
}
