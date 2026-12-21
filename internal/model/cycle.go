package model

import (
	"fmt"
	"time"
)

// ClampDay returns day clamped to the number of days in the given month.
func ClampDay(year int, month time.Month, day int) int {
	if day < 1 {
		day = 1
	}
	last := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day > last {
		return last
	}
	return day
}

// CycleBounds returns the start of the current billing cycle and the next reset time.
// resetDay is 1..31; values outside fall back to 1.
func CycleBounds(now time.Time, resetDay int, loc *time.Location) (time.Time, time.Time) {
	if loc == nil {
		loc = time.Local
	}
	if resetDay < 1 || resetDay > 31 {
		resetDay = 1
	}
	now = now.In(loc)
	y, m, _ := now.Date()
	cand := time.Date(y, m, ClampDay(y, m, resetDay), 0, 0, 0, 0, loc)
	if now.Before(cand) {
		prev := time.Date(y, m, 1, 0, 0, 0, 0, loc).AddDate(0, 0, -1)
		y, m = prev.Year(), prev.Month()
		cand = time.Date(y, m, ClampDay(y, m, resetDay), 0, 0, 0, 0, loc)
	}
	// AddDate on a clamped day (e.g. Jan 31 -> Mar 3) is wrong; compute from year/month directly.
	nextMonthFirst := time.Date(cand.Year(), cand.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, 1, 0)
	ny, nm, _ := nextMonthFirst.Date()
	next := time.Date(ny, nm, ClampDay(ny, nm, resetDay), 0, 0, 0, 0, loc)
	return cand, next
}

// CycleKey returns a deterministic cycle identifier for a cycle start time.
func CycleKey(cycleStart time.Time) string {
	return cycleStart.Format("20060102")
}

// ParseResetTime parses "HH:MM"; invalid values fall back to 00:00.
func ParseResetTime(s string) (hour, minute int) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil {
		return 0, 0
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0
	}
	return h, m
}

// ProviderCycleBounds is like CycleBounds but with an HH:MM reset time.
func ProviderCycleBounds(now time.Time, resetDay int, resetTime string, loc *time.Location) (time.Time, time.Time) {
	if loc == nil {
		loc = time.Local
	}
	if resetDay < 1 || resetDay > 31 {
		resetDay = 1
	}
	hh, mm := ParseResetTime(resetTime)
	now = now.In(loc)
	y, m, _ := now.Date()
	cand := time.Date(y, m, ClampDay(y, m, resetDay), hh, mm, 0, 0, loc)
	if now.Before(cand) {
		prev := time.Date(y, m, 1, 0, 0, 0, 0, loc).AddDate(0, 0, -1)
		y, m = prev.Year(), prev.Month()
		cand = time.Date(y, m, ClampDay(y, m, resetDay), hh, mm, 0, 0, loc)
	}
	nextMonthFirst := time.Date(cand.Year(), cand.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, 1, 0)
	ny, nm, _ := nextMonthFirst.Date()
	next := time.Date(ny, nm, ClampDay(ny, nm, resetDay), hh, mm, 0, 0, loc)
	return cand, next
}
