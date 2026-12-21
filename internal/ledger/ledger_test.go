package ledger

import (
	"testing"

	"alloy/internal/model"
)

func TestMergeIsMaxPerKeyAndCommutative(t *testing.T) {
	a := New()
	b := New()
	a.AddDelta(1, "e1", 10, "20260101", "reality", 100, 200)
	b.AddDelta(1, "e1", 10, "20260101", "reality", 150, 100)
	b.AddDelta(2, "e2", 10, "20260101", "shadowsocks", 50, 60)
	if !a.Merge(b.Snapshot()) {
		t.Fatal("expected change")
	}
	up, down := a.SumUserCycle(10, "20260101")
	if up != 150+50 || down != 200+60 {
		t.Fatalf("unexpected sum up=%d down=%d", up, down)
	}
	// Merging the same snapshot again is idempotent.
	if a.Merge(b.Snapshot()) {
		t.Fatal("expected no change on idempotent merge")
	}
	// Merge a into b produces the same total.
	b.Merge(a.Snapshot())
	up2, down2 := b.SumUserCycle(10, "20260101")
	if up2 != up || down2 != down {
		t.Fatalf("views diverged: %d/%d vs %d/%d", up2, down2, up, down)
	}
}

func TestEpochsSumAndPrune(t *testing.T) {
	l := New()
	l.AddDelta(1, "e1", 7, "20260101", "ss", 10, 10)
	l.AddDelta(1, "e2", 7, "20260101", "ss", 5, 5)
	l.AddDelta(1, "e2", 7, "20260201", "ss", 99, 99)
	up, down := l.SumUserCycle(7, "20260101")
	if up != 15 || down != 15 {
		t.Fatalf("got %d/%d", up, down)
	}
	byProto := l.SumUserCycleProtocol(7, "20260101")
	if byProto["ss"].Uplink != 15 {
		t.Fatalf("proto sum: %+v", byProto)
	}
	if n := l.PruneBefore("20260201"); n != 2 {
		t.Fatalf("pruned %d entries, want 2", n)
	}
	up, _ = l.SumUserCycle(7, "20260101")
	if up != 0 {
		t.Fatal("old cycle not pruned")
	}
	if up, _ := l.SumUserCycle(7, "20260201"); up != 99 {
		t.Fatal("new cycle should remain")
	}
}

func TestEmptyAndSnapshotOrder(t *testing.T) {
	l := New()
	l.Load([]model.CounterEntry{
		{OriginID: 2, Epoch: "a", UserID: 2, Cycle: "20260101", Protocol: "ss", Uplink: 5},
		{OriginID: 1, Epoch: "a", UserID: 1, Cycle: "20260101", Protocol: "reality", Uplink: 3},
	})
	snap := l.Snapshot()
	if len(snap) != 2 || snap[0].OriginID != 1 || snap[1].OriginID != 2 {
		t.Fatalf("unexpected snapshot order: %+v", snap)
	}
}
