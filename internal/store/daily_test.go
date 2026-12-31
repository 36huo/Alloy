package store

import (
	"testing"
	"time"

	"alloy/internal/model"
)

func TestRecordDailyLedgerAndNIC(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u := &model.User{
		Username: "alice", UUID: "u", SSKey: "k", SubToken: "subtoken-daily-1",
		PasswordHash: "h", Enabled: true,
	}
	if _, err := st.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	cycle := time.Now().UTC().Format("20060102")
	day1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	e1 := model.CounterEntry{OriginID: 1, Epoch: "e1", UserID: u.ID, Cycle: cycle, Protocol: "reality", Uplink: 1000, Downlink: 2000}
	// First observation is baseline only.
	if err := st.RecordDailyLedger(day1, []model.CounterEntry{e1}); err != nil {
		t.Fatal(err)
	}
	days, _ := st.DailyTotals("2026-12-30", "2026-12-30")
	if len(days) != 0 {
		t.Fatalf("baseline should not create daily row: %+v", days)
	}
	// Growth is recorded as delta.
	e1.Uplink, e1.Downlink = 1500, 2600
	if err := st.RecordDailyLedger(day1, []model.CounterEntry{e1}); err != nil {
		t.Fatal(err)
	}
	// Repeating the same snapshot must not double count.
	if err := st.RecordDailyLedger(day1, []model.CounterEntry{e1}); err != nil {
		t.Fatal(err)
	}
	day2 := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	e1.Uplink, e1.Downlink = 1700, 2800
	if err := st.RecordDailyLedger(day2, []model.CounterEntry{e1}); err != nil {
		t.Fatal(err)
	}
	days, err = st.DailyTotals("2026-12-30", "2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 || days[0].Day != "2026-12-30" || days[0].UserUplink != 500 || days[0].UserDownlink != 600 ||
		days[1].Day != "2026-12-31" || days[1].UserUplink != 200 || days[1].UserDownlink != 200 {
		t.Fatalf("unexpected daily totals: %+v", days)
	}
	users, _ := st.DailyUserUsage("2026-12-30", "2026-12-31")
	if len(users) != 2 || users[0].Username != "alice" {
		t.Fatalf("unexpected user rows: %+v", users)
	}

	// NIC baseline, delta, cycle change, and same-cycle reset.
	if err := st.RecordNodeNIC(day1, 5, "node5", "cycleA", 100, 200); err != nil {
		t.Fatal(err)
	}
	if rows, _ := st.DailyNodeNIC("2026-12-30", "2026-12-30"); len(rows) != 0 {
		t.Fatalf("NIC baseline should not create daily row: %+v", rows)
	}
	if err := st.RecordNodeNIC(day1, 5, "node5", "cycleA", 150, 260); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordNodeNIC(day1, 5, "node5", "cycleA", 160, 300); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordNodeNIC(day2, 5, "node5", "cycleB", 10, 20); err != nil {
		t.Fatal(err)
	}
	nrows, err := st.DailyNodeNIC("2026-12-30", "2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if len(nrows) != 2 || nrows[0].Day != "2026-12-31" || nrows[0].Rx != 10 || nrows[0].Tx != 20 ||
		nrows[1].Day != "2026-12-30" || nrows[1].Rx != 60 || nrows[1].Tx != 100 {
		t.Fatalf("unexpected NIC rows: %+v", nrows)
	}
}
