package store

import (
	crand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"alloy/internal/model"
)

type Store struct {
	db *sql.DB
}

type Admin struct {
	ID           int64
	Username     string
	PasswordHash string
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode = WAL`); err != nil && path != ":memory:" {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

func randomDigits(n int) string {
	buf := make([]byte, n)
	if _, err := crand.Read(buf); err != nil {
		// Fallback that is still an n-digit string (should virtually never run).
		v := time.Now().UnixNano()
		out := make([]byte, n)
		for i := range out {
			out[n-1-i] = byte('0' + v%10)
			v /= 10
		}
		return string(out)
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = byte('0' + buf[i]%10)
	}
	return string(out)
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token TEXT PRIMARY KEY,
			admin_id INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			public_host TEXT NOT NULL,
			public_port INTEGER NOT NULL,
			reality_sni TEXT NOT NULL,
			reality_target TEXT NOT NULL,
			reality_private_key TEXT NOT NULL,
			reality_public_key TEXT NOT NULL,
			reality_short_id TEXT NOT NULL,
			shadowtls_sni TEXT NOT NULL,
			shadowtls_target TEXT NOT NULL,
			shadowtls_password TEXT NOT NULL,
			shadowtls_port INTEGER NOT NULL,
			xray_reality_port INTEGER NOT NULL,
			xray_ss_port INTEGER NOT NULL,
			xray_api_port INTEGER NOT NULL,
			ss_method TEXT NOT NULL,
			ss_server_psk TEXT NOT NULL,
			fallback_target TEXT NOT NULL DEFAULT '',
			reset_day INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			static_hash TEXT NOT NULL DEFAULT '',
			token_hash TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			api_url TEXT NOT NULL DEFAULT '',
			api_token TEXT NOT NULL DEFAULT '',
			provider_quota_bytes INTEGER NOT NULL DEFAULT 0,
			provider_reset_day INTEGER NOT NULL DEFAULT 0,
			provider_reset_time TEXT NOT NULL DEFAULT '00:00',
			provider_count_mode TEXT NOT NULL DEFAULT 'both',
			provider_drain_percent INTEGER NOT NULL DEFAULT 90,
			extra_sni_routes TEXT NOT NULL DEFAULT '[]',
			xray_custom_rules TEXT NOT NULL DEFAULT '[]',
			user_billing_factor INTEGER NOT NULL DEFAULT 0,
			manual_drain INTEGER NOT NULL DEFAULT 0,
			node_type TEXT NOT NULL DEFAULT 'full',
			ws_path TEXT NOT NULL DEFAULT '',
			ws_host TEXT NOT NULL DEFAULT '',
			tls_sni TEXT NOT NULL DEFAULT '',
			sync_public_key TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			remark TEXT NOT NULL DEFAULT '',
			uuid TEXT NOT NULL,
			ss_key TEXT NOT NULL,
			sub_token TEXT NOT NULL UNIQUE,
			sub_expires_at INTEGER NOT NULL DEFAULT 0,
			password_hash TEXT NOT NULL DEFAULT '',
			clash_template TEXT NOT NULL DEFAULT '',
			surge_template TEXT NOT NULL DEFAULT '',
			sub_ua_filter TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			quota_bytes INTEGER NOT NULL DEFAULT 0,
			reset_day INTEGER NOT NULL DEFAULT 0,
			expires_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			detail TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_sessions (
			token TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS daily_user_usage (
			day TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			username TEXT NOT NULL DEFAULT '',
			uplink INTEGER NOT NULL DEFAULT 0,
			downlink INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (day, user_id)
		)`,
		`CREATE TABLE IF NOT EXISTS daily_node_nic (
			day TEXT NOT NULL,
			node_id INTEGER NOT NULL,
			node_name TEXT NOT NULL DEFAULT '',
			rx INTEGER NOT NULL DEFAULT 0,
			tx INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (day, node_id)
		)`,
		`CREATE TABLE IF NOT EXISTS ledger_highwater (
			origin_id INTEGER NOT NULL,
			epoch TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			cycle TEXT NOT NULL,
			protocol TEXT NOT NULL,
			uplink INTEGER NOT NULL DEFAULT 0,
			downlink INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (origin_id, epoch, user_id, cycle, protocol)
		)`,
		`CREATE TABLE IF NOT EXISTS node_nic_highwater (
			node_id INTEGER PRIMARY KEY,
			cycle TEXT NOT NULL DEFAULT '',
			rx INTEGER NOT NULL DEFAULT 0,
			tx INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS node_status (
			node_id INTEGER PRIMARY KEY,
			last_seen INTEGER NOT NULL DEFAULT 0,
			agent_version TEXT NOT NULL DEFAULT '',
			agent_arch TEXT NOT NULL DEFAULT '',
			xray_ok INTEGER NOT NULL DEFAULT 0,
			user_count INTEGER NOT NULL DEFAULT 0,
			hostname TEXT NOT NULL DEFAULT '',
			load1 REAL NOT NULL DEFAULT 0,
			mem_total INTEGER NOT NULL DEFAULT 0,
			mem_used INTEGER NOT NULL DEFAULT 0,
			nic_rx_total INTEGER NOT NULL DEFAULT 0,
			nic_tx_total INTEGER NOT NULL DEFAULT 0,
			static_hash TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT '',
			config_version INTEGER NOT NULL DEFAULT 0,
			drained INTEGER NOT NULL DEFAULT 0,
			epoch TEXT NOT NULL DEFAULT '',
			provider_rx INTEGER NOT NULL DEFAULT 0,
			provider_tx INTEGER NOT NULL DEFAULT 0,
			provider_counted INTEGER NOT NULL DEFAULT 0,
			provider_quota_bytes INTEGER NOT NULL DEFAULT 0,
			provider_drain_percent INTEGER NOT NULL DEFAULT 90,
			ledger_entries INTEGER NOT NULL DEFAULT 0,
			ledger_digest TEXT NOT NULL DEFAULT '',
			sync_peers TEXT NOT NULL DEFAULT '[]'
		)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// Forward-compatible column additions for databases created by older builds.
	extra := map[string][]struct{ name, def string }{
		"nodes": {
			{"api_url", "TEXT NOT NULL DEFAULT ''"},
			{"api_token", "TEXT NOT NULL DEFAULT ''"},
			{"provider_quota_bytes", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_reset_day", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_reset_time", "TEXT NOT NULL DEFAULT '00:00'"},
			{"provider_count_mode", "TEXT NOT NULL DEFAULT 'both'"},
			{"provider_drain_percent", "INTEGER NOT NULL DEFAULT 90"},
			{"extra_sni_routes", "TEXT NOT NULL DEFAULT '[]'"},
			{"xray_custom_rules", "TEXT NOT NULL DEFAULT '[]'"},
			{"user_billing_factor", "INTEGER NOT NULL DEFAULT 0"},
			{"manual_drain", "INTEGER NOT NULL DEFAULT 0"},
			{"node_type", "TEXT NOT NULL DEFAULT 'full'"},
			{"ws_path", "TEXT NOT NULL DEFAULT ''"},
			{"ws_host", "TEXT NOT NULL DEFAULT ''"},
			{"tls_sni", "TEXT NOT NULL DEFAULT ''"},
			{"sync_public_key", "TEXT NOT NULL DEFAULT ''"},
		},
		"users": {
			{"password_hash", "TEXT NOT NULL DEFAULT ''"},
			{"sub_expires_at", "INTEGER NOT NULL DEFAULT 0"},
			{"clash_template", "TEXT NOT NULL DEFAULT ''"},
			{"surge_template", "TEXT NOT NULL DEFAULT ''"},
			{"sub_ua_filter", "TEXT NOT NULL DEFAULT ''"},
		},
		"node_status": {
			{"agent_arch", "TEXT NOT NULL DEFAULT ''"},
			{"config_version", "INTEGER NOT NULL DEFAULT 0"},
			{"drained", "INTEGER NOT NULL DEFAULT 0"},
			{"epoch", "TEXT NOT NULL DEFAULT ''"},
			{"provider_rx", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_tx", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_counted", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_quota_bytes", "INTEGER NOT NULL DEFAULT 0"},
			{"provider_drain_percent", "INTEGER NOT NULL DEFAULT 90"},
			{"ledger_entries", "INTEGER NOT NULL DEFAULT 0"},
			{"ledger_digest", "TEXT NOT NULL DEFAULT ''"},
			{"sync_peers", "TEXT NOT NULL DEFAULT '[]'"},
		},
	}
	for table, cols := range extra {
		for _, c := range cols {
			if err := s.ensureColumn(table, c.name, c.def); err != nil {
				return err
			}
		}
	}
	// Ensure every user has a valid single-line User-Agent value (>= 8 chars).
	// Empty, multi-line, or too-short legacy values get a fresh 8-digit default.
	rows, err := s.db.Query(`SELECT id, sub_ua_filter FROM users`)
	if err != nil {
		return err
	}
	type uaFix struct {
		id     int64
		filter string
	}
	var fixes []uaFix
	for rows.Next() {
		var id int64
		var filter string
		if err := rows.Scan(&id, &filter); err != nil {
			rows.Close()
			return err
		}
		filter = strings.TrimSpace(filter)
		if filter == "" || strings.ContainsAny(filter, "\r\n") || utf8.RuneCountInString(filter) < 8 {
			fixes = append(fixes, uaFix{id: id})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, f := range fixes {
		if _, err := s.db.Exec(`UPDATE users SET sub_ua_filter=? WHERE id=?`, randomDigits(8), f.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureColumn(table, col, def string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == col {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, col, def))
	return err
}

// ---- settings ----

func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) DefaultResetDay() int {
	v, _ := s.GetSetting("default_reset_day")
	d, err := strconv.Atoi(v)
	if err != nil || d < 1 || d > 31 {
		return 1
	}
	return d
}

func (s *Store) Timezone() *time.Location {
	v, _ := s.GetSetting("timezone")
	if v == "" {
		v = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(v)
	if err != nil {
		return time.Local
	}
	return loc
}

func (s *Store) ConfigVersion() int64 {
	v, _ := s.GetSetting("config_version")
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (s *Store) SetConfigVersion(v int64) error {
	return s.SetSetting("config_version", strconv.FormatInt(v, 10))
}

func (s *Store) BumpConfigVersion() (int64, error) {
	v := s.ConfigVersion() + 1
	return v, s.SetConfigVersion(v)
}

// ClusterSecret returns the shared secret used to sign configs and authenticate peer sync.
func (s *Store) ClusterSecret() (string, error) {
	return s.GetSetting("cluster_secret")
}

func (s *Store) EnsureClusterSecret(gen func(int) string) (string, error) {
	v, err := s.ClusterSecret()
	if err != nil {
		return "", err
	}
	if v != "" {
		return v, nil
	}
	v = gen(32)
	if err := s.SetSetting("cluster_secret", v); err != nil {
		return "", err
	}
	return v, nil
}

// ---- admins / sessions ----

func (s *Store) AdminCount() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

func (s *Store) CreateAdmin(username, passwordHash string) error {
	_, err := s.db.Exec(`INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)`, username, passwordHash, time.Now().Unix())
	return err
}

func (s *Store) GetAdminByUsername(username string) (*Admin, error) {
	a := &Admin{}
	err := s.db.QueryRow(`SELECT id,username,password_hash FROM admins WHERE username=?`, username).Scan(&a.ID, &a.Username, &a.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func (s *Store) GetAdminByID(id int64) (*Admin, error) {
	a := &Admin{}
	err := s.db.QueryRow(`SELECT id,username,password_hash FROM admins WHERE id=?`, id).Scan(&a.ID, &a.Username, &a.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func (s *Store) CreateSession(token string, adminID, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token,admin_id,expires_at) VALUES(?,?,?)`, token, adminID, expiresAt)
	return err
}

func (s *Store) GetSession(token string) (int64, int64, error) {
	var aid, exp int64
	err := s.db.QueryRow(`SELECT admin_id,expires_at FROM sessions WHERE token=?`, token).Scan(&aid, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	return aid, exp, err
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token=?`, token)
	return err
}

// ---- nodes ----

const nodeCols = `id,name,public_host,public_port,reality_sni,reality_target,reality_private_key,reality_public_key,reality_short_id,shadowtls_sni,shadowtls_target,shadowtls_password,shadowtls_port,xray_reality_port,xray_ss_port,xray_api_port,ss_method,ss_server_psk,fallback_target,reset_day,enabled,static_hash,created_at,updated_at,api_url,api_token,provider_quota_bytes,provider_reset_day,provider_reset_time,provider_count_mode,provider_drain_percent,extra_sni_routes,xray_custom_rules,user_billing_factor,manual_drain,node_type,ws_path,ws_host,tls_sni,sync_public_key`

func scanNode(sc interface{ Scan(...any) error }) (*model.Node, error) {
	n := &model.Node{}
	var enabled int
	var extraJSON, rulesJSON string
	var manualDrain int
	err := sc.Scan(&n.ID, &n.Name, &n.PublicHost, &n.PublicPort, &n.RealitySNI, &n.RealityTarget,
		&n.RealityPrivateKey, &n.RealityPublicKey, &n.RealityShortID, &n.ShadowTLSSNI, &n.ShadowTLSTarget,
		&n.ShadowTLSPassword, &n.ShadowTLSPort, &n.XrayRealityPort, &n.XraySSPort, &n.XrayAPIPort,
		&n.SSMethod, &n.SSServerPSK, &n.FallbackTarget, &n.ResetDay, &enabled, &n.StaticHash, &n.CreatedAt, &n.UpdatedAt,
		&n.APIURL, &n.APIToken, &n.ProviderQuotaBytes, &n.ProviderResetDay, &n.ProviderResetTime, &n.ProviderCountMode, &n.ProviderDrainPercent, &extraJSON, &rulesJSON, &n.UserBillingFactor, &manualDrain,
		&n.NodeType, &n.WSPath, &n.WSHost, &n.TLSSNI, &n.SyncPublicKey)
	if err != nil {
		return nil, err
	}
	n.Enabled = enabled != 0
	n.ManualDrain = manualDrain != 0
	if extraJSON != "" {
		_ = json.Unmarshal([]byte(extraJSON), &n.ExtraSNIRoutes)
	}
	if rulesJSON != "" {
		_ = json.Unmarshal([]byte(rulesJSON), &n.XrayCustomRules)
	}
	return n, nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) CreateNode(n *model.Node) (int64, error) {
	now := time.Now().Unix()
	if n.CreatedAt == 0 {
		n.CreatedAt = now
	}
	n.UpdatedAt = now
	if n.ProviderResetTime == "" {
		n.ProviderResetTime = "00:00"
	}
	if n.ProviderCountMode == "" {
		n.ProviderCountMode = "both"
	}
	if n.ProviderDrainPercent == 0 {
		n.ProviderDrainPercent = 90
	}
	extraJSON, _ := json.Marshal(n.ExtraSNIRoutes)
	if len(extraJSON) == 0 || string(extraJSON) == "null" {
		extraJSON = []byte("[]")
	}
	rulesJSON, _ := json.Marshal(n.XrayCustomRules)
	if len(rulesJSON) == 0 || string(rulesJSON) == "null" {
		rulesJSON = []byte("[]")
	}
	if n.NodeType == "" {
		n.NodeType = model.NodeTypeFull
	}
	res, err := s.db.Exec(`INSERT INTO nodes(name,public_host,public_port,reality_sni,reality_target,reality_private_key,reality_public_key,reality_short_id,shadowtls_sni,shadowtls_target,shadowtls_password,shadowtls_port,xray_reality_port,xray_ss_port,xray_api_port,ss_method,ss_server_psk,fallback_target,reset_day,enabled,static_hash,token_hash,created_at,updated_at,api_url,api_token,provider_quota_bytes,provider_reset_day,provider_reset_time,provider_count_mode,provider_drain_percent,extra_sni_routes,xray_custom_rules,user_billing_factor,manual_drain,node_type,ws_path,ws_host,tls_sni)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		n.Name, n.PublicHost, n.PublicPort, n.RealitySNI, n.RealityTarget, n.RealityPrivateKey, n.RealityPublicKey,
		n.RealityShortID, n.ShadowTLSSNI, n.ShadowTLSTarget, n.ShadowTLSPassword, n.ShadowTLSPort,
		n.XrayRealityPort, n.XraySSPort, n.XrayAPIPort, n.SSMethod, n.SSServerPSK, n.FallbackTarget,
		n.ResetDay, boolInt(n.Enabled), n.StaticHash, tokenHash(n.APIToken), n.CreatedAt, n.UpdatedAt,
		n.APIURL, n.APIToken, n.ProviderQuotaBytes, n.ProviderResetDay, n.ProviderResetTime, n.ProviderCountMode, n.ProviderDrainPercent, string(extraJSON), string(rulesJSON), n.UserBillingFactor, boolInt(n.ManualDrain),
		n.NodeType, n.WSPath, n.WSHost, n.TLSSNI)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	n.ID = id
	return id, nil
}

func (s *Store) UpdateNode(n *model.Node) error {
	n.UpdatedAt = time.Now().Unix()
	extraJSON, _ := json.Marshal(n.ExtraSNIRoutes)
	if len(extraJSON) == 0 || string(extraJSON) == "null" {
		extraJSON = []byte("[]")
	}
	rulesJSON, _ := json.Marshal(n.XrayCustomRules)
	if len(rulesJSON) == 0 || string(rulesJSON) == "null" {
		rulesJSON = []byte("[]")
	}
	if n.NodeType == "" {
		n.NodeType = model.NodeTypeFull
	}
	_, err := s.db.Exec(`UPDATE nodes SET name=?,public_host=?,public_port=?,reality_sni=?,reality_target=?,reality_private_key=?,reality_public_key=?,reality_short_id=?,shadowtls_sni=?,shadowtls_target=?,shadowtls_password=?,shadowtls_port=?,xray_reality_port=?,xray_ss_port=?,xray_api_port=?,ss_method=?,ss_server_psk=?,fallback_target=?,reset_day=?,enabled=?,static_hash=?,updated_at=?,api_url=?,provider_quota_bytes=?,provider_reset_day=?,provider_reset_time=?,provider_count_mode=?,provider_drain_percent=?,extra_sni_routes=?,xray_custom_rules=?,user_billing_factor=?,manual_drain=?,node_type=?,ws_path=?,ws_host=?,tls_sni=? WHERE id=?`,
		n.Name, n.PublicHost, n.PublicPort, n.RealitySNI, n.RealityTarget, n.RealityPrivateKey, n.RealityPublicKey,
		n.RealityShortID, n.ShadowTLSSNI, n.ShadowTLSTarget, n.ShadowTLSPassword, n.ShadowTLSPort,
		n.XrayRealityPort, n.XraySSPort, n.XrayAPIPort, n.SSMethod, n.SSServerPSK, n.FallbackTarget,
		n.ResetDay, boolInt(n.Enabled), n.StaticHash, n.UpdatedAt,
		n.APIURL, n.ProviderQuotaBytes, n.ProviderResetDay, n.ProviderResetTime, n.ProviderCountMode, n.ProviderDrainPercent, string(extraJSON), string(rulesJSON), n.UserBillingFactor, boolInt(n.ManualDrain),
		n.NodeType, n.WSPath, n.WSHost, n.TLSSNI, n.ID)
	return err
}

func (s *Store) GetNode(id int64) (*model.Node, error) {
	row := s.db.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id=?`, id)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return n, err
}

func (s *Store) ListNodes() ([]model.Node, error) {
	rows, err := s.db.Query(`SELECT ` + nodeCols + ` FROM nodes ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *Store) DeleteNode(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM node_status WHERE node_id=?`,
		`DELETE FROM nodes WHERE id=?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateNodeAPIToken(id int64, token string) error {
	_, err := s.db.Exec(`UPDATE nodes SET api_token=?,token_hash=?,updated_at=? WHERE id=?`, token, tokenHash(token), time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateNodeStaticHash(id int64, hash string) error {
	_, err := s.db.Exec(`UPDATE nodes SET static_hash=? WHERE id=?`, hash, id)
	return err
}

func (s *Store) UpdateNodeSyncPublicKey(id int64, key string) error {
	_, err := s.db.Exec(`UPDATE nodes SET sync_public_key=?,updated_at=? WHERE id=?`, key, time.Now().Unix(), id)
	return err
}

// ---- node status ----

func (s *Store) UpsertNodeStatus(st *model.NodeStatus) error {
	syncJSON, _ := json.Marshal(st.SyncPeers)
	if len(syncJSON) == 0 || string(syncJSON) == "null" {
		syncJSON = []byte("[]")
	}
	_, err := s.db.Exec(`INSERT INTO node_status(node_id,last_seen,agent_version,agent_arch,config_version,xray_ok,drained,user_count,hostname,load1,mem_total,mem_used,nic_rx_total,nic_tx_total,static_hash,epoch,provider_rx,provider_tx,provider_counted,provider_quota_bytes,provider_drain_percent,message,ledger_entries,ledger_digest,sync_peers)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET last_seen=excluded.last_seen,agent_version=excluded.agent_version,agent_arch=excluded.agent_arch,config_version=excluded.config_version,xray_ok=excluded.xray_ok,drained=excluded.drained,user_count=excluded.user_count,hostname=excluded.hostname,load1=excluded.load1,mem_total=excluded.mem_total,mem_used=excluded.mem_used,nic_rx_total=excluded.nic_rx_total,nic_tx_total=excluded.nic_tx_total,static_hash=excluded.static_hash,epoch=excluded.epoch,provider_rx=excluded.provider_rx,provider_tx=excluded.provider_tx,provider_counted=excluded.provider_counted,provider_quota_bytes=excluded.provider_quota_bytes,provider_drain_percent=excluded.provider_drain_percent,message=excluded.message,ledger_entries=excluded.ledger_entries,ledger_digest=excluded.ledger_digest,sync_peers=excluded.sync_peers`,
		st.NodeID, st.LastSeen, st.AgentVersion, st.AgentArch, st.ConfigVersion, boolInt(st.XrayOK), boolInt(st.Drained), st.UserCount, st.Hostname, st.Load1,
		st.MemTotal, st.MemUsed, st.NICRxTotal, st.NICTxTotal, st.StaticHash, st.Epoch, st.ProviderRX, st.ProviderTX, st.ProviderCounted, st.ProviderQuotaBytes, st.ProviderDrainPercent, st.Message,
		st.LedgerEntries, st.LedgerDigest, string(syncJSON))
	return err
}

func scanStatus(sc interface{ Scan(...any) error }) (model.NodeStatus, error) {
	var st model.NodeStatus
	var xrayOK, drained int
	var syncJSON string
	err := sc.Scan(&st.NodeID, &st.LastSeen, &st.AgentVersion, &st.AgentArch, &st.ConfigVersion, &xrayOK, &drained, &st.UserCount, &st.Hostname, &st.Load1,
		&st.MemTotal, &st.MemUsed, &st.NICRxTotal, &st.NICTxTotal, &st.StaticHash, &st.Epoch, &st.ProviderRX, &st.ProviderTX, &st.ProviderCounted, &st.ProviderQuotaBytes, &st.ProviderDrainPercent, &st.Message,
		&st.LedgerEntries, &st.LedgerDigest, &syncJSON)
	st.XrayOK = xrayOK != 0
	st.Drained = drained != 0
	if syncJSON != "" {
		_ = json.Unmarshal([]byte(syncJSON), &st.SyncPeers)
	}
	return st, err
}

func (s *Store) GetNodeStatus(nodeID int64) (*model.NodeStatus, error) {
	row := s.db.QueryRow(`SELECT node_id,last_seen,agent_version,agent_arch,config_version,xray_ok,drained,user_count,hostname,load1,mem_total,mem_used,nic_rx_total,nic_tx_total,static_hash,epoch,provider_rx,provider_tx,provider_counted,provider_quota_bytes,provider_drain_percent,message,ledger_entries,ledger_digest,sync_peers FROM node_status WHERE node_id=?`, nodeID)
	st, err := scanStatus(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Store) ListNodeStatuses() (map[int64]model.NodeStatus, error) {
	rows, err := s.db.Query(`SELECT node_id,last_seen,agent_version,agent_arch,config_version,xray_ok,drained,user_count,hostname,load1,mem_total,mem_used,nic_rx_total,nic_tx_total,static_hash,epoch,provider_rx,provider_tx,provider_counted,provider_quota_bytes,provider_drain_percent,message,ledger_entries,ledger_digest,sync_peers FROM node_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]model.NodeStatus{}
	for rows.Next() {
		st, err := scanStatus(rows)
		if err != nil {
			return nil, err
		}
		out[st.NodeID] = st
	}
	return out, rows.Err()
}

// ---- users ----

const userCols = `id,username,remark,uuid,ss_key,sub_token,sub_expires_at,password_hash,clash_template,surge_template,sub_ua_filter,enabled,quota_bytes,reset_day,expires_at,created_at,updated_at`

func scanUser(sc interface{ Scan(...any) error }) (*model.User, error) {
	u := &model.User{}
	var enabled int
	err := sc.Scan(&u.ID, &u.Username, &u.Remark, &u.UUID, &u.SSKey, &u.SubToken, &u.SubExpiresAt, &u.PasswordHash, &u.ClashTemplate, &u.SurgeTemplate, &u.SubUAFilter, &enabled, &u.QuotaBytes, &u.ResetDay, &u.ExpiresAt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Enabled = enabled != 0
	return u, nil
}

func (s *Store) CreateUser(u *model.User) (int64, error) {
	if strings.TrimSpace(u.SubUAFilter) == "" {
		u.SubUAFilter = randomDigits(8)
	}
	now := time.Now().Unix()
	if u.CreatedAt == 0 {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	res, err := s.db.Exec(`INSERT INTO users(username,remark,uuid,ss_key,sub_token,sub_expires_at,password_hash,clash_template,surge_template,sub_ua_filter,enabled,quota_bytes,reset_day,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.Username, u.Remark, u.UUID, u.SSKey, u.SubToken, u.SubExpiresAt, u.PasswordHash, u.ClashTemplate, u.SurgeTemplate, u.SubUAFilter, boolInt(u.Enabled), u.QuotaBytes, u.ResetDay, u.ExpiresAt, u.CreatedAt, u.UpdatedAt)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	u.ID = id
	return id, nil
}

func (s *Store) UpdateUser(u *model.User) error {
	u.UpdatedAt = time.Now().Unix()
	_, err := s.db.Exec(`UPDATE users SET username=?,remark=?,password_hash=?,enabled=?,quota_bytes=?,reset_day=?,expires_at=?,updated_at=? WHERE id=?`,
		u.Username, u.Remark, u.PasswordHash, boolInt(u.Enabled), u.QuotaBytes, u.ResetDay, u.ExpiresAt, u.UpdatedAt, u.ID)
	return err
}

func (s *Store) GetUser(id int64) (*model.User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username=?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) GetUserBySubToken(token string) (*model.User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE sub_token=?`, token))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) ListUsers() ([]model.User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) UpdateUserTemplates(id int64, clashTemplate, surgeTemplate string) error {
	_, err := s.db.Exec(`UPDATE users SET clash_template=?,surge_template=?,updated_at=? WHERE id=?`, clashTemplate, surgeTemplate, time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateUserSubscription(id int64, token string, expiresAt int64) error {
	_, err := s.db.Exec(`UPDATE users SET sub_token=?,sub_expires_at=?,updated_at=? WHERE id=?`, token, expiresAt, time.Now().Unix(), id)
	return err
}

func (s *Store) RotateUserCredentials(id int64, uuid, ssKey, subToken string) error {
	_, err := s.db.Exec(`UPDATE users SET uuid=?,ss_key=?,sub_token=?,sub_expires_at=0,updated_at=? WHERE id=?`,
		uuid, ssKey, subToken, time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateUserSubUAFilter(id int64, filter string) error {
	_, err := s.db.Exec(`UPDATE users SET sub_ua_filter=?,updated_at=? WHERE id=?`, filter, time.Now().Unix(), id)
	return err
}

// ---- user self-service sessions ----

func (s *Store) CreateUserSession(token string, userID, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO user_sessions(token,user_id,expires_at) VALUES(?,?,?)`, token, userID, expiresAt)
	return err
}

func (s *Store) GetUserSession(token string) (int64, int64, error) {
	var uid, exp int64
	err := s.db.QueryRow(`SELECT user_id,expires_at FROM user_sessions WHERE token=?`, token).Scan(&uid, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	return uid, exp, err
}

func (s *Store) DeleteUserSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM user_sessions WHERE token=?`, token)
	return err
}

func (s *Store) DeleteUserSessions(userID int64) error {
	_, err := s.db.Exec(`DELETE FROM user_sessions WHERE user_id=?`, userID)
	return err
}

func (s *Store) AddAudit(actor, action, detail string) {
	_, _ = s.db.Exec(`INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)`, time.Now().Unix(), actor, action, detail)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
