package controller

import (
	"sort"
	"time"

	"alloy/internal/model"
)

type NodeView struct {
	model.Node
	Status          *model.NodeStatus `json:"status,omitempty"`
	Online          bool              `json:"online"`
	ActiveUsers     int               `json:"active_users"`
	NICRxCycle      int64             `json:"nic_rx_cycle"`
	NICTxCycle      int64             `json:"nic_tx_cycle"`
	ProviderCounted int64             `json:"provider_counted"`
	Drained         bool              `json:"drained"`
	NICCycleStart   int64             `json:"nic_cycle_start"`
	NICNextReset    int64             `json:"nic_next_reset"`
}

// computeUserViews computes approximate cycle usage from the merged ledger cache
// and evaluates blocked status locally (for display; nodes enforce independently).
func (s *Server) computeUserViews(now time.Time) ([]model.UserView, error) {
	users, err := s.store.ListUsers()
	if err != nil {
		return nil, err
	}
	defReset := s.store.DefaultResetDay()
	loc := s.store.Timezone()
	views := make([]model.UserView, 0, len(users))
	for _, u := range users {
		effReset := u.ResetDay
		if effReset < 1 || effReset > 31 {
			effReset = defReset
		}
		start, next := model.CycleBounds(now, effReset, loc)
		cycle := model.CycleKey(start)
		up, down := s.usage.SumUserCycle(u.ID, cycle)
		usedUp, usedDown := safeUsageInt64(up), safeUsageInt64(down)
		used := safeAddInt64(usedUp, usedDown)
		reason := ""
		if !u.Enabled {
			reason = "disabled"
		} else if u.ExpiresAt > 0 && now.Unix() > u.ExpiresAt {
			reason = "expired"
		} else if u.QuotaBytes > 0 && used >= u.QuotaBytes {
			reason = "quota_exceeded"
		}
		views = append(views, model.UserView{
			User:              u,
			UsedBytes:         used,
			UsedUplink:        usedUp,
			UsedDownlink:      usedDown,
			CycleStart:        start.Unix(),
			NextReset:         next.Unix(),
			EffectiveResetDay: effReset,
			Blocked:           reason != "",
			BlockReason:       reason,
		})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	return views, nil
}

func (s *Server) nodeViews(now time.Time) ([]NodeView, []model.UserView, error) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		return nil, nil, err
	}
	views, err := s.computeUserViews(now)
	if err != nil {
		return nil, nil, err
	}
	statuses, err := s.store.ListNodeStatuses()
	if err != nil {
		return nil, nil, err
	}
	activeUsers := 0
	for _, v := range views {
		if !v.Blocked {
			activeUsers++
		}
	}
	defReset := s.store.DefaultResetDay()
	loc := s.store.Timezone()
	out := make([]NodeView, 0, len(nodes))
	for i := range nodes {
		n := nodes[i]
		nv := NodeView{Node: n}
		if st, ok := statuses[n.ID]; ok {
			stCopy := st
			nv.Status = &stCopy
			nv.Online = n.Enabled && now.Unix()-st.LastSeen <= 60
			nv.NICRxCycle = int64(st.ProviderRX)
			nv.NICTxCycle = int64(st.ProviderTX)
			nv.ProviderCounted = int64(st.ProviderCounted)
			nv.Drained = st.Drained
		}
		if n.Enabled {
			nv.ActiveUsers = activeUsers
		}
		rd := n.ProviderResetDay
		if rd < 1 || rd > 31 {
			rd = defReset
		}
		rt := n.ProviderResetTime
		if rt == "" {
			rt = "00:00"
		}
		start, next := model.ProviderCycleBounds(now, rd, rt, loc)
		nv.NICCycleStart = start.Unix()
		nv.NICNextReset = next.Unix()
		out = append(out, nv)
	}
	return out, views, nil
}
