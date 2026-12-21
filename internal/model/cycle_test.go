package model

import (
	"testing"
	"time"
)

func TestCycleBounds(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Shanghai")
	cases := []struct {
		name     string
		now      time.Time
		resetDay int
		wantY    int
		wantM    time.Month
		wantD    int
		nextY    int
		nextM    time.Month
		nextD    int
	}{
		{
			name: "mid month reset day 1", now: time.Date(2026, 3, 15, 12, 0, 0, 0, loc), resetDay: 1,
			wantY: 2026, wantM: 3, wantD: 1, nextY: 2026, nextM: 4, nextD: 1,
		},
		{
			name: "before reset day 10", now: time.Date(2026, 3, 5, 12, 0, 0, 0, loc), resetDay: 10,
			wantY: 2026, wantM: 2, wantD: 10, nextY: 2026, nextM: 3, nextD: 10,
		},
		{
			name: "reset day 31 in february clamps", now: time.Date(2026, 2, 28, 12, 0, 0, 0, loc), resetDay: 31,
			wantY: 2026, wantM: 2, wantD: 28, nextY: 2026, nextM: 3, nextD: 31,
		},
		{
			name: "just before boundary", now: time.Date(2026, 3, 1, 0, 0, 0, 0, loc).Add(-time.Second), resetDay: 1,
			wantY: 2026, wantM: 2, wantD: 1, nextY: 2026, nextM: 3, nextD: 1,
		},
		{
			name: "year rollover", now: time.Date(2026, 1, 2, 0, 0, 0, 0, loc), resetDay: 5,
			wantY: 2025, wantM: 12, wantD: 5, nextY: 2026, nextM: 1, nextD: 5,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, next := CycleBounds(tc.now, tc.resetDay, loc)
			if start.Year() != tc.wantY || start.Month() != tc.wantM || start.Day() != tc.wantD {
				t.Fatalf("start = %v, want %d-%d-%d", start, tc.wantY, tc.wantM, tc.wantD)
			}
			if next.Year() != tc.nextY || next.Month() != tc.nextM || next.Day() != tc.nextD {
				t.Fatalf("next = %v, want %d-%d-%d", next, tc.nextY, tc.nextM, tc.nextD)
			}
			if !next.After(start) {
				t.Fatalf("next %v not after start %v", next, start)
			}
		})
	}
}
