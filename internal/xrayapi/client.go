package xrayapi

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"alloy/internal/model"
	handlerpb "alloy/internal/pb/handler"
	protocolpb "alloy/internal/pb/protocol"
	serialpb "alloy/internal/pb/serial"
	ss2022pb "alloy/internal/pb/ss2022"
	statspb "alloy/internal/pb/stats"
	vlesspb "alloy/internal/pb/vless"
)

const (
	TypeVlessAccount  = "xray.proxy.vless.Account"
	TypeSS2022Account = "xray.proxy.shadowsocks_2022.Account"
	TypeAddUser       = "xray.app.proxyman.command.AddUserOperation"
	TypeRemoveUser    = "xray.app.proxyman.command.RemoveUserOperation"

	ProtoVLESS  = "vless"
	ProtoSS2022 = "ss2022"
)

type UserSpec struct {
	Email    string
	Protocol string
	UUID     string
	Flow     string
	SSKey    string
}

type SysStats struct {
	Uptime uint32
}

type Backend interface {
	ListUsers(ctx context.Context, tag string) ([]string, error)
	AddUser(ctx context.Context, tag string, spec UserSpec) error
	RemoveUser(ctx context.Context, tag, email string) error
	// UserStats returns cumulative counters keyed by email.
	UserStats(ctx context.Context) (map[string]model.UserUsage, error)
	SysStats(ctx context.Context) (SysStats, error)
	Close() error
}

type Client struct {
	conn    *grpc.ClientConn
	handler handlerpb.HandlerServiceClient
	stats   statspb.StatsServiceClient
}

func Dial(addr string) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return &Client{
		conn:    conn,
		handler: handlerpb.NewHandlerServiceClient(conn),
		stats:   statspb.NewStatsServiceClient(conn),
	}, nil
}

func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) ListUsers(ctx context.Context, tag string) ([]string, error) {
	resp, err := c.handler.GetInboundUsers(ctx, &handlerpb.GetInboundUserRequest{Tag: tag})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Users))
	for _, u := range resp.Users {
		if u.Email != "" {
			out = append(out, u.Email)
		}
	}
	return out, nil
}

func buildUser(spec UserSpec) (*protocolpb.User, error) {
	var acc proto.Message
	var typeName string
	switch spec.Protocol {
	case ProtoVLESS:
		acc = &vlesspb.Account{Id: spec.UUID, Flow: spec.Flow, Encryption: ""}
		typeName = TypeVlessAccount
	case ProtoSS2022:
		acc = &ss2022pb.Account{Key: spec.SSKey}
		typeName = TypeSS2022Account
	default:
		return nil, fmt.Errorf("unknown protocol %q", spec.Protocol)
	}
	b, err := proto.Marshal(acc)
	if err != nil {
		return nil, err
	}
	return &protocolpb.User{
		Level:   0,
		Email:   spec.Email,
		Account: &serialpb.TypedMessage{Type: typeName, Value: b},
	}, nil
}

func (c *Client) AddUser(ctx context.Context, tag string, spec UserSpec) error {
	user, err := buildUser(spec)
	if err != nil {
		return err
	}
	opBytes, err := proto.Marshal(&handlerpb.AddUserOperation{User: user})
	if err != nil {
		return err
	}
	_, err = c.handler.AlterInbound(ctx, &handlerpb.AlterInboundRequest{
		Tag: tag,
		Operation: &serialpb.TypedMessage{
			Type:  TypeAddUser,
			Value: opBytes,
		},
	})
	return err
}

func (c *Client) RemoveUser(ctx context.Context, tag, email string) error {
	opBytes, err := proto.Marshal(&handlerpb.RemoveUserOperation{Email: email})
	if err != nil {
		return err
	}
	_, err = c.handler.AlterInbound(ctx, &handlerpb.AlterInboundRequest{
		Tag: tag,
		Operation: &serialpb.TypedMessage{
			Type:  TypeRemoveUser,
			Value: opBytes,
		},
	})
	return err
}

func (c *Client) UserStats(ctx context.Context) (map[string]model.UserUsage, error) {
	resp, err := c.stats.QueryStats(ctx, &statspb.QueryStatsRequest{Pattern: "user>>>"})
	if err != nil {
		return nil, err
	}
	out := map[string]model.UserUsage{}
	for _, st := range resp.Stat {
		if st == nil {
			continue
		}
		email, dir, ok := parseUserStat(st.Name)
		if !ok {
			continue
		}
		u := out[email]
		if dir == "uplink" {
			u.Uplink += st.Value
		} else {
			u.Downlink += st.Value
		}
		out[email] = u
	}
	return out, nil
}

func parseUserStat(name string) (email, dir string, ok bool) {
	const prefix = "user>>>"
	if !strings.HasPrefix(name, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(name, prefix)
	i := strings.LastIndex(rest, ">>>traffic>>>")
	if i < 0 {
		return "", "", false
	}
	email = rest[:i]
	dir = rest[i+len(">>>traffic>>>"):]
	if dir != "uplink" && dir != "downlink" {
		return "", "", false
	}
	return email, dir, true
}

func (c *Client) SysStats(ctx context.Context) (SysStats, error) {
	resp, err := c.stats.GetSysStats(ctx, &statspb.SysStatsRequest{})
	if err != nil {
		return SysStats{}, err
	}
	return SysStats{Uptime: resp.Uptime}, nil
}

func IsAlreadyExists(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "already exists")
}

func IsNotFound(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "not found")
}

func IsUnimplemented(err error) bool {
	return status.Code(err) == codes.Unimplemented
}

// ---- Mock backend for local development / tests ----

type Mock struct {
	mu       sync.Mutex
	users    map[string]map[string]UserSpec
	counters map[string]model.UserUsage
	start    time.Time
	simulate bool
	seed     uint64
}

func NewMock(simulate bool) *Mock {
	return &Mock{
		users:    map[string]map[string]UserSpec{},
		counters: map[string]model.UserUsage{},
		start:    time.Now(),
		simulate: simulate,
		seed:     0x9e3779b97f4a7c15,
	}
}

func (m *Mock) Close() error { return nil }

func (m *Mock) ListUsers(_ context.Context, tag string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := m.users[tag]
	out := make([]string, 0, len(set))
	for email := range set {
		out = append(out, email)
	}
	return out, nil
}

func (m *Mock) AddUser(_ context.Context, tag string, spec UserSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[tag] == nil {
		m.users[tag] = map[string]UserSpec{}
	}
	if _, ok := m.users[tag][spec.Email]; ok {
		return fmt.Errorf("User %s already exists.", spec.Email)
	}
	m.users[tag][spec.Email] = spec
	return nil
}

func (m *Mock) GetUserSpec(_ context.Context, tag, email string) (UserSpec, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	spec, ok := m.users[tag][email]
	return spec, ok
}

func (m *Mock) RemoveUser(_ context.Context, tag, email string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[tag][email]; !ok {
		return fmt.Errorf("User %s not found.", email)
	}
	delete(m.users[tag], email)
	return nil
}

func (m *Mock) nextRand() uint64 {
	// xorshift64*
	x := m.seed
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	m.seed = x
	return x * 2685821657736338717
}

func (m *Mock) UserStats(_ context.Context) (map[string]model.UserUsage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.simulate {
		seen := map[string]bool{}
		for _, set := range m.users {
			for email := range set {
				if seen[email] {
					continue
				}
				seen[email] = true
				u := m.counters[email]
				up := int64(m.nextRand()%300000) + 1024
				down := int64(m.nextRand()%2000000) + 2048
				u.Uplink += up
				u.Downlink += down
				m.counters[email] = u
			}
		}
	}
	out := make(map[string]model.UserUsage, len(m.counters))
	for k, v := range m.counters {
		out[k] = v
	}
	return out, nil
}

func (m *Mock) SysStats(_ context.Context) (SysStats, error) {
	return SysStats{Uptime: uint32(time.Since(m.start).Seconds())}, nil
}
