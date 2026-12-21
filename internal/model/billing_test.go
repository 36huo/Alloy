package model

import "testing"

func TestEffectiveUserBillingFactor(t *testing.T) {
	cases := []struct {
		p    NodePolicy
		want int
	}{
		{NodePolicy{ProviderCountMode: "both"}, 200},
		{NodePolicy{ProviderCountMode: "tx"}, 100},
		{NodePolicy{ProviderCountMode: "rx"}, 100},
		{NodePolicy{}, 200},
		{NodePolicy{ProviderCountMode: "both", UserBillingFactor: 150}, 150},
		{NodePolicy{ProviderCountMode: "tx", UserBillingFactor: 200}, 200},
	}
	for _, c := range cases {
		if got := c.p.EffectiveUserBillingFactor(); got != c.want {
			t.Fatalf("policy %+v factor=%d want %d", c.p, got, c.want)
		}
	}
}
