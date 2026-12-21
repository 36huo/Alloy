package model

import (
	"testing"
	"time"
)

func timeLocationUTC(t *testing.T) *time.Location { t.Helper(); return time.UTC }

func parseTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSignVerifyConfig(t *testing.T) {
	payload := ConfigPayload{
		Version:  3,
		Settings: ConfigSettings{DefaultResetDay: 1, Timezone: "UTC"},
		Users:    []ConfigUser{{ID: 1, Username: "a", UUID: "u", SSKey: "k", Enabled: true}},
	}
	sc, err := SignConfig("secret", payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyConfig("secret", sc)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 3 || len(got.Users) != 1 || got.Users[0].Username != "a" {
		t.Fatalf("unexpected payload %+v", got)
	}
	sc.MAC = "bad"
	if _, err := VerifyConfig("secret", sc); err == nil {
		t.Fatal("expected signature error")
	}
	sc2, _ := SignConfig("secret", payload)
	if _, err := VerifyConfig("wrong", sc2); err == nil {
		t.Fatal("expected wrong secret error")
	}
}

func TestProviderCycleBounds(t *testing.T) {
	loc := timeLocationUTC(t)
	start, next := ProviderCycleBounds(parseTime(t, "2026-03-15T12:00:00Z"), 10, "08:30", loc)
	if start.Format("2006-01-02 15:04") != "2026-03-10 08:30" || next.Format("2006-01-02 15:04") != "2026-04-10 08:30" {
		t.Fatalf("got %s -> %s", start, next)
	}
	start, next = ProviderCycleBounds(parseTime(t, "2026-03-10T08:00:00Z"), 10, "08:30", loc)
	if start.Format("2006-01-02 15:04") != "2026-02-10 08:30" || next.Format("2006-01-02 15:04") != "2026-03-10 08:30" {
		t.Fatalf("before reset got %s -> %s", start, next)
	}
}
