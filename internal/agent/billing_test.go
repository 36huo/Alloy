package agent

import (
	"testing"

	"alloy/internal/ledger"
)

func TestApplyBillingFactor(t *testing.T) {
	cases := []struct {
		val    int64
		factor int
		want   uint64
	}{
		{1000, 100, 1000},
		{1000, 200, 2000},
		{1001, 200, 2002},
		{3, 150, 4},
		{-5, 200, 0},
		{10, 0, 10},
		{1 << 62, 1000, ledger.MaxCounterValue},
	}
	for _, c := range cases {
		if got := applyBillingFactor(c.val, c.factor); got != c.want {
			t.Fatalf("applyBillingFactor(%d,%d)=%d want %d", c.val, c.factor, got, c.want)
		}
	}
}
