package controller

import (
	"net/http"
	"strconv"
	"time"
)

type dailySummaryView struct {
	Day          string `json:"day"`
	UserUplink   int64  `json:"user_uplink"`
	UserDownlink int64  `json:"user_downlink"`
	UserTotal    int64  `json:"user_total"`
	NICRx        int64  `json:"nic_rx"`
	NICTx        int64  `json:"nic_tx"`
	NICTotal     int64  `json:"nic_total"`
}

func (s *Server) handleDailyStats(w http.ResponseWriter, r *http.Request) {
	days := 30
	if q := r.URL.Query().Get("days"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			days = n
		}
	}
	if days < 1 {
		days = 1
	}
	if days > 365 {
		days = 365
	}
	cst := time.FixedZone("CST", 8*3600)
	now := time.Now().In(cst)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, cst)
	start := today.AddDate(0, 0, -(days - 1))
	startDay, endDay := start.Format("2006-01-02"), today.Format("2006-01-02")

	byDay := map[string]*dailySummaryView{}
	order := make([]string, 0, days)
	for d := start; !d.After(today); d = d.AddDate(0, 0, 1) {
		key := d.Format("2006-01-02")
		byDay[key] = &dailySummaryView{Day: key}
		order = append(order, key)
	}
	totals, err := s.store.DailyTotals(startDay, endDay)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, t := range totals {
		v := byDay[t.Day]
		if v == nil {
			continue
		}
		v.UserUplink = t.UserUplink
		v.UserDownlink = t.UserDownlink
		v.UserTotal = t.UserUplink + t.UserDownlink
		v.NICRx = t.NICRx
		v.NICTx = t.NICTx
		v.NICTotal = t.NICRx + t.NICTx
	}
	users, err := s.store.DailyUserUsage(startDay, endDay)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodes, err := s.store.DailyNodeNIC(startDay, endDay)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dayViews := make([]dailySummaryView, 0, len(order))
	for _, d := range order {
		dayViews = append(dayViews, *byDay[d])
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"start_day": startDay,
		"end_day":   endDay,
		"days":      dayViews,
		"users":     users,
		"nodes":     nodes,
	})
}
