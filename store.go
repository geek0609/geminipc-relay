package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrMachineLimitReached = errors.New("machine limit reached")
	ErrZoneCapacityReached = errors.New("subdomain capacity reached")
	ErrUserDisabled        = errors.New("account disabled")
	ErrClaimLost           = errors.New("allocation modified concurrently")
)

type User struct {
	GoogleSub   string
	Email       string
	MaxMachines sql.NullInt64
	DisabledAt  string
	CreatedAt   string
	UpdatedAt   string
}

type AuthSession struct {
	LoginID       string
	UserCode      string
	MachineID     string
	MachineLabel  string
	CodeChallenge string
	OAuthState    string
	CSRFToken     string
	Status        string // pending, google_verified, approved, denied, consumed
	GoogleSub     string
	Email         string
	ExpiresAt     time.Time
	CreatedAt     time.Time
}

type Machine struct {
	UserSub          string
	MachineID        string
	MachineLabel     string
	Hostname         string
	TunnelName       string
	TunnelID         string
	DNSRecordID      string
	TokenHash        string
	OriginPort       int
	Generation       int64
	Status           string // provisioning, active, released, revoked
	LastConnectedAt  string
	TunnelReleasedAt string
	CreatedAt        string
	UpdatedAt        string
}

type Store struct {
	db *sql.DB
}

func OpenStore(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Single connection serializes SQLite writes in-process without SQLITE_BUSY contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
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

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
	google_sub TEXT PRIMARY KEY,
	email TEXT NOT NULL,
	max_machines INTEGER,
	disabled_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(lower(email));

CREATE TABLE IF NOT EXISTS auth_sessions (
	login_id TEXT PRIMARY KEY,
	user_code TEXT NOT NULL,
	machine_id TEXT NOT NULL,
	machine_label TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	oauth_state TEXT NOT NULL UNIQUE,
	csrf_token TEXT NOT NULL,
	status TEXT NOT NULL,
	google_sub TEXT NOT NULL DEFAULT '',
	email TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);

CREATE TABLE IF NOT EXISTS machines (
	user_sub TEXT NOT NULL REFERENCES users(google_sub),
	machine_id TEXT NOT NULL,
	machine_label TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL UNIQUE,
	tunnel_name TEXT NOT NULL UNIQUE,
	tunnel_id TEXT NOT NULL DEFAULT '',
	dns_record_id TEXT NOT NULL DEFAULT '',
	token_hash TEXT UNIQUE,
	origin_port INTEGER NOT NULL DEFAULT 3006,
	generation INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL,
	last_connected_at TEXT NOT NULL DEFAULT '',
	tunnel_released_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	PRIMARY KEY (user_sub, machine_id)
);
CREATE INDEX IF NOT EXISTS idx_machines_status_connected ON machines(status, last_connected_at);
`
	_, err := s.db.Exec(schema)
	return err
}

func nowISO() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func (s *Store) UpsertUser(ctx context.Context, sub, email string) (User, error) {
	now := nowISO()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO users (google_sub, email, created_at, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(google_sub) DO UPDATE SET email = excluded.email, updated_at = excluded.updated_at
`, sub, email, now, now)
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, sub)
}

func (s *Store) GetUser(ctx context.Context, sub string) (User, error) {
	var u User
	err := s.db.QueryRowContext(ctx, `
SELECT google_sub, email, max_machines, disabled_at, created_at, updated_at
FROM users WHERE google_sub = ?
`, sub).Scan(&u.GoogleSub, &u.Email, &u.MaxMachines, &u.DisabledAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.db.QueryRowContext(ctx, `
SELECT google_sub, email, max_machines, disabled_at, created_at, updated_at
FROM users WHERE lower(email) = lower(?)
LIMIT 1
`, email).Scan(&u.GoogleSub, &u.Email, &u.MaxMachines, &u.DisabledAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (s *Store) SetUserDisabled(ctx context.Context, sub string, disabled bool) error {
	val := ""
	if disabled {
		val = nowISO()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET disabled_at = ?, updated_at = ? WHERE google_sub = ?`, val, nowISO(), sub)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetUserMaxMachines(ctx context.Context, sub string, limit int) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET max_machines = ?, updated_at = ? WHERE google_sub = ?`, limit, nowISO(), sub)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Auth sessions ---

func (s *Store) CreateAuthSession(ctx context.Context, sess AuthSession) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO auth_sessions (
	login_id, user_code, machine_id, machine_label, code_challenge,
	oauth_state, csrf_token, status, google_sub, email, expires_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, sess.LoginID, sess.UserCode, sess.MachineID, sess.MachineLabel, sess.CodeChallenge,
		sess.OAuthState, sess.CSRFToken, sess.Status, sess.GoogleSub, sess.Email,
		sess.ExpiresAt.UTC().Format(time.RFC3339Nano), sess.CreatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func scanAuthSession(row interface{ Scan(...any) error }) (AuthSession, error) {
	var sess AuthSession
	var expStr, createdStr string
	err := row.Scan(
		&sess.LoginID, &sess.UserCode, &sess.MachineID, &sess.MachineLabel, &sess.CodeChallenge,
		&sess.OAuthState, &sess.CSRFToken, &sess.Status, &sess.GoogleSub, &sess.Email,
		&expStr, &createdStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthSession{}, ErrNotFound
	}
	if err != nil {
		return AuthSession{}, err
	}
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return sess, nil
}

func (s *Store) GetAuthSession(ctx context.Context, loginID string) (AuthSession, error) {
	return scanAuthSession(s.db.QueryRowContext(ctx, `
SELECT login_id, user_code, machine_id, machine_label, code_challenge,
       oauth_state, csrf_token, status, google_sub, email, expires_at, created_at
FROM auth_sessions WHERE login_id = ?
`, loginID))
}

func (s *Store) GetAuthSessionByState(ctx context.Context, state string) (AuthSession, error) {
	return scanAuthSession(s.db.QueryRowContext(ctx, `
SELECT login_id, user_code, machine_id, machine_label, code_challenge,
       oauth_state, csrf_token, status, google_sub, email, expires_at, created_at
FROM auth_sessions WHERE oauth_state = ?
`, state))
}

func (s *Store) MarkAuthSessionGoogleVerified(ctx context.Context, loginID, sub, email string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_sessions
SET status = 'google_verified', google_sub = ?, email = ?
WHERE login_id = ? AND status IN ('pending', 'google_verified') AND expires_at > ?
`, sub, email, loginID, nowISO())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) DecideAuthSession(ctx context.Context, loginID, status string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_sessions
SET status = ?
WHERE login_id = ? AND status = 'google_verified' AND expires_at > ?
`, status, loginID, nowISO())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) ConsumeAuthSession(ctx context.Context, loginID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_sessions
SET status = 'consumed'
WHERE login_id = ? AND status = 'approved' AND expires_at > ?
`, loginID, nowISO())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) ReopenAuthSession(ctx context.Context, loginID string) {
	_, _ = s.db.ExecContext(ctx, `
UPDATE auth_sessions SET status = 'approved'
WHERE login_id = ? AND status = 'consumed' AND expires_at > ?
`, loginID, nowISO())
}

func (s *Store) DeleteExpiredAuthSessions(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE expires_at < ?`, olderThan.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// --- Machines ---

func scanMachine(row interface{ Scan(...any) error }) (Machine, error) {
	var m Machine
	var tokenHash sql.NullString
	err := row.Scan(
		&m.UserSub, &m.MachineID, &m.MachineLabel, &m.Hostname, &m.TunnelName,
		&m.TunnelID, &m.DNSRecordID, &tokenHash, &m.OriginPort, &m.Generation,
		&m.Status, &m.LastConnectedAt, &m.TunnelReleasedAt, &m.CreatedAt, &m.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, err
	}
	m.TokenHash = tokenHash.String
	return m, nil
}

const machineColumns = `
user_sub, machine_id, machine_label, hostname, tunnel_name,
tunnel_id, dns_record_id, token_hash, origin_port, generation,
status, last_connected_at, tunnel_released_at, created_at, updated_at
`

func (s *Store) GetMachine(ctx context.Context, userSub, machineID string) (Machine, error) {
	return scanMachine(s.db.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE user_sub = ? AND machine_id = ?`,
		userSub, machineID))
}

func (s *Store) GetMachineByHostname(ctx context.Context, hostname string) (Machine, error) {
	return scanMachine(s.db.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE hostname = ?`, hostname))
}

func (s *Store) LookupMachineByTokenHash(ctx context.Context, tokenHash string) (Machine, User, error) {
	m, err := scanMachine(s.db.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE token_hash = ?`, tokenHash))
	if err != nil {
		return Machine{}, User{}, err
	}
	if m.Status == "revoked" {
		return Machine{}, User{}, ErrNotFound
	}
	u, err := s.GetUser(ctx, m.UserSub)
	if err != nil {
		return Machine{}, User{}, err
	}
	if u.DisabledAt != "" {
		return Machine{}, u, ErrUserDisabled
	}
	return m, u, nil
}

// ReserveMachine atomically enforces per-user and zone-wide caps and bumps the allocation generation.
func (s *Store) ReserveMachine(ctx context.Context, userSub, machineID, machineLabel, hostname, tunnelName string, originPort, defaultUserCap, maxActiveDNS int) (Machine, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Machine{}, err
	}
	defer tx.Rollback()

	var maxMachines sql.NullInt64
	var disabledAt string
	err = tx.QueryRowContext(ctx, `SELECT max_machines, disabled_at FROM users WHERE google_sub = ?`, userSub).
		Scan(&maxMachines, &disabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, err
	}
	if disabledAt != "" {
		return Machine{}, ErrUserDisabled
	}

	userCap := defaultUserCap
	if maxMachines.Valid && maxMachines.Int64 > 0 {
		userCap = int(maxMachines.Int64)
	}

	var existingGen int64
	var existingStatus, existingDNS string
	exists := true
	err = tx.QueryRowContext(ctx, `
SELECT generation, status, dns_record_id FROM machines WHERE user_sub = ? AND machine_id = ?
`, userSub, machineID).Scan(&existingGen, &existingStatus, &existingDNS)
	if errors.Is(err, sql.ErrNoRows) {
		exists = false
	} else if err != nil {
		return Machine{}, err
	}

	// Count other active/provisioning machines for this user.
	var userActive int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM machines
WHERE user_sub = ? AND machine_id != ? AND status IN ('active', 'provisioning')
`, userSub, machineID).Scan(&userActive); err != nil {
		return Machine{}, err
	}
	if userActive >= userCap {
		return Machine{}, fmt.Errorf("%w (max %d machines per Google account)", ErrMachineLimitReached, userCap)
	}

	// Count global active DNS records excluding this machine if it already holds one.
	if !exists || existingDNS == "" {
		var globalDNS int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM machines WHERE dns_record_id != '' AND status IN ('active', 'provisioning')
`).Scan(&globalDNS); err != nil {
			return Machine{}, err
		}
		if globalDNS >= maxActiveDNS {
			return Machine{}, ErrZoneCapacityReached
		}
	}

	now := nowISO()
	if !exists {
		_, err = tx.ExecContext(ctx, `
INSERT INTO machines (
	user_sub, machine_id, machine_label, hostname, tunnel_name,
	origin_port, generation, status, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, 1, 'provisioning', ?, ?)
`, userSub, machineID, machineLabel, hostname, tunnelName, originPort, now, now)
		if err != nil {
			return Machine{}, err
		}
	} else {
		nextStatus := existingStatus
		if nextStatus == "released" || nextStatus == "revoked" {
			nextStatus = "provisioning"
		}
		_, err = tx.ExecContext(ctx, `
UPDATE machines
SET machine_label = CASE WHEN ? != '' THEN ? ELSE machine_label END,
    origin_port = ?,
    generation = generation + 1,
    status = ?,
    tunnel_released_at = '',
    updated_at = ?
WHERE user_sub = ? AND machine_id = ?
`, machineLabel, machineLabel, originPort, nextStatus, now, userSub, machineID)
		if err != nil {
			return Machine{}, err
		}
	}

	m, err := scanMachine(tx.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE user_sub = ? AND machine_id = ?`,
		userSub, machineID))
	if err != nil {
		return Machine{}, err
	}
	if err := tx.Commit(); err != nil {
		return Machine{}, err
	}
	return m, nil
}

func (s *Store) RecordTunnel(ctx context.Context, userSub, machineID, tunnelID string, gen int64) (int64, error) {
	nextGen := gen + 1
	res, err := s.db.ExecContext(ctx, `
UPDATE machines SET tunnel_id = ?, generation = ?, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, tunnelID, nextGen, nowISO(), userSub, machineID, gen)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrClaimLost
	}
	return nextGen, nil
}

func (s *Store) RecordDNS(ctx context.Context, userSub, machineID, dnsRecordID string, gen int64) (int64, error) {
	nextGen := gen + 1
	res, err := s.db.ExecContext(ctx, `
UPDATE machines SET dns_record_id = ?, generation = ?, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, dnsRecordID, nextGen, nowISO(), userSub, machineID, gen)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrClaimLost
	}
	return nextGen, nil
}

func (s *Store) MarkMachineReady(ctx context.Context, userSub, machineID string, originPort int, gen int64) error {
	now := nowISO()
	res, err := s.db.ExecContext(ctx, `
UPDATE machines
SET status = 'active', origin_port = ?, last_connected_at = ?, tunnel_released_at = '', updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, originPort, now, now, userSub, machineID, gen)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrClaimLost
	}
	return nil
}

func (s *Store) TouchMachineConnected(ctx context.Context, userSub, machineID string) error {
	now := nowISO()
	_, err := s.db.ExecContext(ctx, `
UPDATE machines SET last_connected_at = ?, updated_at = ? WHERE user_sub = ? AND machine_id = ?
`, now, now, userSub, machineID)
	return err
}

func (s *Store) SetMachineTokenHash(ctx context.Context, userSub, machineID, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE machines SET token_hash = ?, updated_at = ? WHERE user_sub = ? AND machine_id = ?
`, tokenHash, nowISO(), userSub, machineID)
	return err
}

// ClaimRevoke commits auth revocation immediately before external Cloudflare teardown.
func (s *Store) ClaimRevoke(ctx context.Context, userSub, machineID string) (Machine, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Machine{}, err
	}
	defer tx.Rollback()

	m, err := scanMachine(tx.QueryRowContext(ctx,
		`SELECT `+machineColumns+` FROM machines WHERE user_sub = ? AND machine_id = ?`,
		userSub, machineID))
	if err != nil {
		return Machine{}, err
	}
	now := nowISO()
	_, err = tx.ExecContext(ctx, `
UPDATE machines
SET status = 'revoked', token_hash = NULL, generation = generation + 1, updated_at = ?
WHERE user_sub = ? AND machine_id = ?
`, now, userSub, machineID)
	if err != nil {
		return Machine{}, err
	}
	m.Generation++
	m.Status = "revoked"
	m.TokenHash = ""
	if err := tx.Commit(); err != nil {
		return Machine{}, err
	}
	return m, nil
}

func (s *Store) ClearMachineResources(ctx context.Context, userSub, machineID string, gen int64, markReleased bool) error {
	now := nowISO()
	if markReleased {
		res, err := s.db.ExecContext(ctx, `
UPDATE machines
SET status = 'released', tunnel_id = '', dns_record_id = '', tunnel_released_at = ?, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, now, now, userSub, machineID, gen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrClaimLost
		}
		return nil
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE machines
SET tunnel_id = '', dns_record_id = '', tunnel_released_at = ?, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, now, now, userSub, machineID, gen)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrClaimLost
	}
	return nil
}

func (s *Store) ClaimRelease(ctx context.Context, userSub, machineID string, gen int64) (int64, error) {
	nextGen := gen + 1
	res, err := s.db.ExecContext(ctx, `
UPDATE machines SET generation = ?, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ? AND status = 'active'
`, nextGen, nowISO(), userSub, machineID, gen)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrClaimLost
	}
	return nextGen, nil
}

func (s *Store) ListIdleMachines(ctx context.Context, cutoff time.Time) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT `+machineColumns+` FROM machines
WHERE status = 'active' AND tunnel_id != '' AND last_connected_at != '' AND last_connected_at < ?
ORDER BY last_connected_at ASC
`, cutoff.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Machine
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

func (s *Store) ListMachinesByUser(ctx context.Context, userSub string) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT `+machineColumns+` FROM machines WHERE user_sub = ? ORDER BY created_at ASC
`, userSub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Machine
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

type MachineOverview struct {
	Email           string
	UserDisabled    bool
	MachineID       string
	MachineLabel    string
	Hostname        string
	Status          string
	TunnelID        string
	DNSRecordID     string
	LastConnectedAt string
}

func (s *Store) ListAllMachines(ctx context.Context) ([]MachineOverview, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT u.email, u.disabled_at, m.machine_id, m.machine_label, m.hostname, m.status, m.tunnel_id, m.dns_record_id, m.last_connected_at
FROM machines m
JOIN users u ON u.google_sub = m.user_sub
ORDER BY u.email ASC, m.created_at ASC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []MachineOverview
	for rows.Next() {
		var o MachineOverview
		var disabled string
		if err := rows.Scan(&o.Email, &disabled, &o.MachineID, &o.MachineLabel, &o.Hostname, &o.Status, &o.TunnelID, &o.DNSRecordID, &o.LastConnectedAt); err != nil {
			return nil, err
		}
		o.UserDisabled = disabled != ""
		list = append(list, o)
	}
	return list, rows.Err()
}
