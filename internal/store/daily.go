package store

import (
	"database/sql"
	"errors"
	"math"
	"time"

	"alloy/internal/model"
)

var cstZone = time.FixedZone("CST", 8*3600)

func dayKey(t time.Time) string { return t.In(cstZone).Format("2006-01-02") }

type DailyTotals struct {
	Day          string `json:"day"`
	UserUplink   int64  `json:"user_uplink"`
	UserDownlink int64  `json:"user_downlink"`
	NICRx        int64  `json:"nic_rx"`
	NICTx        int64  `json:"nic_tx"`
}

type DailyUserRow struct {
	Day      string `json:"day"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Uplink   int64  `json:"uplink"`
	Downlink int64  `json:"downlink"`
}

type DailyNodeRow struct {
	Day      string `json:"day"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Rx       int64  `json:"rx"`
	Tx       int64  `json:"tx"`
}

func saturatingInt64Add(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func safeUintToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// RecordDailyLedger computes per-user deltas from the merged cumulative ledger
// against persisted high-water marks and adds them to the current CST day.
// First-seen keys are baselined without adding historical traffic.
func (s *Store) RecordDailyLedger(now time.Time, entries []model.CounterEntry) error {
	day := dayKey(now)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	type key struct {
		origin   int64
		epoch    string
		user     int64
		cycle    string
		protocol string
	}
	type hw struct{ up, down int64 }
	marks := map[key]hw{}
	rows, err := tx.Query(`SELECT origin_id,epoch,user_id,cycle,protocol,uplink,downlink FROM ledger_highwater`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var v hw
		if err := rows.Scan(&k.origin, &k.epoch, &k.user, &k.cycle, &k.protocol, &v.up, &v.down); err != nil {
			rows.Close()
			return err
		}
		marks[k] = v
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	userNames := map[int64]string{}
	urows, err := tx.Query(`SELECT id,username FROM users`)
	if err != nil {
		return err
	}
	for urows.Next() {
		var id int64
		var name string
		if err := urows.Scan(&id, &name); err != nil {
			urows.Close()
			return err
		}
		userNames[id] = name
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return err
	}
	urows.Close()

	type delta struct{ up, down int64 }
	deltas := map[int64]delta{}
	for _, e := range entries {
		k := key{e.OriginID, e.Epoch, e.UserID, e.Cycle, e.Protocol}
		cur := hw{safeUintToInt64(e.Uplink), safeUintToInt64(e.Downlink)}
		prev, ok := marks[k]
		if !ok {
			marks[k] = cur
			if _, err := tx.Exec(`INSERT INTO ledger_highwater(origin_id,epoch,user_id,cycle,protocol,uplink,downlink) VALUES(?,?,?,?,?,?,?)
				ON CONFLICT(origin_id,epoch,user_id,cycle,protocol) DO UPDATE SET uplink=excluded.uplink,downlink=excluded.downlink`,
				k.origin, k.epoch, k.user, k.cycle, k.protocol, cur.up, cur.down); err != nil {
				return err
			}
			continue
		}
		du := int64(0)
		dd := int64(0)
		if cur.up > prev.up {
			du = cur.up - prev.up
		}
		if cur.down > prev.down {
			dd = cur.down - prev.down
		}
		if du == 0 && dd == 0 {
			continue
		}
		marks[k] = cur
		if _, err := tx.Exec(`UPDATE ledger_highwater SET uplink=?,downlink=? WHERE origin_id=? AND epoch=? AND user_id=? AND cycle=? AND protocol=?`,
			cur.up, cur.down, k.origin, k.epoch, k.user, k.cycle, k.protocol); err != nil {
			return err
		}
		d := deltas[e.UserID]
		d.up = saturatingInt64Add(d.up, du)
		d.down = saturatingInt64Add(d.down, dd)
		deltas[e.UserID] = d
	}
	for userID, d := range deltas {
		name := userNames[userID]
		if _, err := tx.Exec(`INSERT INTO daily_user_usage(day,user_id,username,uplink,downlink) VALUES(?,?,?,?,?)
			ON CONFLICT(day,user_id) DO UPDATE SET
				uplink=MIN(9223372036854775807, uplink + excluded.uplink),
				downlink=MIN(9223372036854775807, downlink + excluded.downlink),
				username=CASE WHEN excluded.username<>'' THEN excluded.username ELSE username END`,
			day, userID, name, d.up, d.down); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordNodeNIC computes the daily NIC delta from the provider-cycle cumulative
// counters reported by an agent, keyed by node and provider cycle. The first
// observation is baselined; a cycle change or counter reset counts the new value.
func (s *Store) RecordNodeNIC(now time.Time, nodeID int64, nodeName, cycle string, rx, tx uint64) error {
	if nodeID <= 0 || cycle == "" {
		return nil
	}
	curRx, curTx := safeUintToInt64(rx), safeUintToInt64(tx)
	day := dayKey(now)
	dbtx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer dbtx.Rollback()
	var prevCycle string
	var prevRx, prevTx int64
	err = dbtx.QueryRow(`SELECT cycle,rx,tx FROM node_nic_highwater WHERE node_id=?`, nodeID).Scan(&prevCycle, &prevRx, &prevTx)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := dbtx.Exec(`INSERT INTO node_nic_highwater(node_id,cycle,rx,tx) VALUES(?,?,?,?)`, nodeID, cycle, curRx, curTx); err != nil {
			return err
		}
		return dbtx.Commit()
	}
	if err != nil {
		return err
	}
	var dRx, dTx int64
	if prevCycle != cycle {
		dRx, dTx = curRx, curTx
	} else {
		if curRx >= prevRx {
			dRx = curRx - prevRx
		} else {
			dRx = curRx
		}
		if curTx >= prevTx {
			dTx = curTx - prevTx
		} else {
			dTx = curTx
		}
	}
	if _, err := dbtx.Exec(`UPDATE node_nic_highwater SET cycle=?,rx=?,tx=? WHERE node_id=?`, cycle, curRx, curTx, nodeID); err != nil {
		return err
	}
	if dRx > 0 || dTx > 0 {
		if _, err := dbtx.Exec(`INSERT INTO daily_node_nic(day,node_id,node_name,rx,tx) VALUES(?,?,?,?,?)
			ON CONFLICT(day,node_id) DO UPDATE SET
				rx=MIN(9223372036854775807, rx + excluded.rx),
				tx=MIN(9223372036854775807, tx + excluded.tx),
				node_name=CASE WHEN excluded.node_name<>'' THEN excluded.node_name ELSE node_name END`,
			day, nodeID, nodeName, dRx, dTx); err != nil {
			return err
		}
	}
	return dbtx.Commit()
}

func (s *Store) DailyTotals(startDay, endDay string) ([]DailyTotals, error) {
	totals := map[string]*DailyTotals{}
	get := func(day string) *DailyTotals {
		v := totals[day]
		if v == nil {
			v = &DailyTotals{Day: day}
			totals[day] = v
		}
		return v
	}
	rows, err := s.db.Query(`SELECT day, SUM(uplink), SUM(downlink) FROM daily_user_usage WHERE day>=? AND day<=? GROUP BY day`, startDay, endDay)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var day string
		var up, down int64
		if err := rows.Scan(&day, &up, &down); err != nil {
			rows.Close()
			return nil, err
		}
		v := get(day)
		v.UserUplink = up
		v.UserDownlink = down
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	nrows, err := s.db.Query(`SELECT day, SUM(rx), SUM(tx) FROM daily_node_nic WHERE day>=? AND day<=? GROUP BY day`, startDay, endDay)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var day string
		var rx, tx int64
		if err := nrows.Scan(&day, &rx, &tx); err != nil {
			nrows.Close()
			return nil, err
		}
		v := get(day)
		v.NICRx = rx
		v.NICTx = tx
	}
	if err := nrows.Err(); err != nil {
		nrows.Close()
		return nil, err
	}
	nrows.Close()
	// Return days ascending.
	out := make([]DailyTotals, 0, len(totals))
	for _, v := range totals {
		out = append(out, *v)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Day < out[i].Day {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

func (s *Store) DailyUserUsage(startDay, endDay string) ([]DailyUserRow, error) {
	rows, err := s.db.Query(`SELECT day,user_id,username,uplink,downlink FROM daily_user_usage WHERE day>=? AND day<=? ORDER BY day DESC, (uplink+downlink) DESC, user_id`, startDay, endDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DailyUserRow
	for rows.Next() {
		var r DailyUserRow
		if err := rows.Scan(&r.Day, &r.UserID, &r.Username, &r.Uplink, &r.Downlink); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DailyNodeNIC(startDay, endDay string) ([]DailyNodeRow, error) {
	rows, err := s.db.Query(`SELECT day,node_id,node_name,rx,tx FROM daily_node_nic WHERE day>=? AND day<=? ORDER BY day DESC, node_id`, startDay, endDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DailyNodeRow
	for rows.Next() {
		var r DailyNodeRow
		if err := rows.Scan(&r.Day, &r.NodeID, &r.NodeName, &r.Rx, &r.Tx); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
