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
	ErrAccountDeleting     = errors.New("account is being deleted")
	ErrCleanupPending      = errors.New("some tunnels or DNS records still have to be removed")
	ErrSeveralAccounts     = errors.New("several accounts have this email; use a hostname instead")
)

type User struct {
	GoogleSub   string
	Email       string
	MaxMachines sql.NullInt64
	DisabledAt  string
	DeletingAt  string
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
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(ON)", path)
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

// Check reads from the database file.
func (s *Store) Check(ctx context.Context) error {
	var n int
	return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM users LIMIT 1)`).Scan(&n)
}

// CountDNSRecords counts what ReserveMachine compares with the limit.
func (s *Store) CountDNSRecords(ctx context.Context) (n int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM machines WHERE dns_record_id != ''`).Scan(&n)
	return n, err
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

CREATE TABLE IF NOT EXISTS banned_accounts (
	id TEXT PRIMARY KEY,
	created_at TEXT NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// CREATE TABLE IF NOT EXISTS does not add columns to a table that is already there.
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'deleting_at'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := s.db.Exec(`ALTER TABLE users ADD COLUMN deleting_at TEXT NOT NULL DEFAULT ''`)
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
SELECT google_sub, email, max_machines, disabled_at, deleting_at, created_at, updated_at
FROM users WHERE google_sub = ?
`, sub).Scan(&u.GoogleSub, &u.Email, &u.MaxMachines, &u.DisabledAt, &u.DeletingAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (User, error) {
	// An email can move to another Google account, so it may match more than one.
	subs, err := s.queryStrings(ctx, `SELECT google_sub FROM users WHERE lower(email) = lower(?) LIMIT 2`, email)
	if err != nil {
		return User{}, err
	}
	switch len(subs) {
	case 0:
		return User{}, ErrNotFound
	case 1:
		return s.GetUser(ctx, subs[0])
	}
	return User{}, ErrSeveralAccounts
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

// DropOldestSignIns keeps the newest sign-ins that have no Google account yet. Expired ones go first, because they are older.
func (s *Store) DropOldestSignIns(ctx context.Context, keep int) error {
	_, err := s.db.ExecContext(ctx, `
DELETE FROM auth_sessions WHERE login_id IN (
	SELECT login_id FROM auth_sessions WHERE status = 'pending' ORDER BY expires_at DESC LIMIT -1 OFFSET ?
)`, keep)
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

// RefuseAuthSession ends a sign-in and forgets its Google account.
func (s *Store) RefuseAuthSession(ctx context.Context, loginID string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE auth_sessions
SET status = 'denied', google_sub = '', email = ''
WHERE login_id = ? AND status IN ('pending', 'google_verified')
`, loginID)
	return err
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

func (s *Store) ReopenAuthSession(ctx context.Context, loginID string) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE auth_sessions SET status = 'approved'
WHERE login_id = ? AND status = 'consumed' AND expires_at > ?
`, loginID, nowISO())
	return err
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
	if u.DeletingAt != "" {
		return Machine{}, User{}, ErrNotFound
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
	var disabledAt, deletingAt string
	err = tx.QueryRowContext(ctx, `SELECT max_machines, disabled_at, deleting_at FROM users WHERE google_sub = ?`, userSub).
		Scan(&maxMachines, &disabledAt, &deletingAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, err
	}
	if disabledAt != "" {
		return Machine{}, ErrUserDisabled
	}
	if deletingAt != "" {
		return Machine{}, ErrAccountDeleting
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

	// Count every DNS record we hold, including those a failed cleanup left behind, unless this machine already has one.
	if !exists || existingDNS == "" {
		var globalDNS int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM machines WHERE dns_record_id != ''
`).Scan(&globalDNS); err != nil {
			return Machine{}, err
		}
		if globalDNS >= maxActiveDNS {
			return Machine{}, ErrZoneCapacityReached
		}
	}

	now := nowISO()
	if !exists {
		// Starting at the current time instead of 1 keeps a request for a deleted row from matching its replacement.
		_, err = tx.ExecContext(ctx, `
INSERT INTO machines (
	user_sub, machine_id, machine_label, hostname, tunnel_name,
	origin_port, generation, status, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, 'provisioning', ?, ?)
`, userSub, machineID, machineLabel, hostname, tunnelName, originPort, time.Now().UnixNano(), now, now)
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

// --- Deletion and retention ---

func (s *Store) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, rows.Err()
}

func (s *Store) IsBanned(ctx context.Context, banID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM banned_accounts WHERE id = ?`, banID).Scan(&n)
	return n > 0, err
}

func (s *Store) RemoveBan(ctx context.Context, banID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM banned_accounts WHERE id = ?`, banID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkUserDeleting signs out every machine of the account and stops new sign-ins until its data is gone.
func (s *Store) MarkUserDeleting(ctx context.Context, sub string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := nowISO()
	res, err := tx.ExecContext(ctx, `UPDATE users SET deleting_at = ?, updated_at = ? WHERE google_sub = ?`, now, now, sub)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET token_hash = NULL WHERE user_sub = ?`, sub); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE google_sub = ?`, sub); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListDeletingUsers(ctx context.Context) ([]string, error) {
	return s.queryStrings(ctx, `SELECT google_sub FROM users WHERE deleting_at != '' ORDER BY deleting_at`)
}

// EraseUser deletes every row about an account marked for deletion, once none of its machines holds a tunnel or DNS record.
// A banned account leaves only banID behind.
func (s *Store) EraseUser(ctx context.Context, sub, banID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var disabledAt string
	err = tx.QueryRowContext(ctx, `SELECT disabled_at FROM users WHERE google_sub = ? AND deleting_at != ''`, sub).Scan(&disabledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var left int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM machines
WHERE user_sub = ? AND (status != 'revoked' OR tunnel_id != '' OR dns_record_id != '')
`, sub).Scan(&left); err != nil {
		return err
	}
	if left > 0 {
		return ErrCleanupPending
	}
	if disabledAt != "" {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO banned_accounts (id, created_at) VALUES (?, ?)`, banID, nowISO()); err != nil {
			return err
		}
	}
	for _, query := range []string{
		`DELETE FROM auth_sessions WHERE google_sub = ?`,
		`DELETE FROM machines WHERE user_sub = ?`,
		`DELETE FROM users WHERE google_sub = ?`,
	} {
		if _, err := tx.ExecContext(ctx, query, sub); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListLeftoverMachines finds machines whose cleanup or setup failed before the given times.
func (s *Store) ListLeftoverMachines(ctx context.Context, revokedBefore, setupBefore time.Time) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT `+machineColumns+` FROM machines
WHERE (status = 'revoked' AND (tunnel_id != '' OR dns_record_id != '') AND updated_at < ?)
   OR (status = 'provisioning' AND updated_at < ?)
ORDER BY updated_at ASC
`, revokedBefore.UTC().Format(time.RFC3339Nano), setupBefore.UTC().Format(time.RFC3339Nano))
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

// ClaimLeftover takes over a machine from ListLeftoverMachines, unless it changed since.
func (s *Store) ClaimLeftover(ctx context.Context, m Machine) (Machine, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE machines SET generation = generation + 1, updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ? AND status = ?
`, nowISO(), m.UserSub, m.MachineID, m.Generation, m.Status)
	if err != nil {
		return Machine{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Machine{}, ErrClaimLost
	}
	m.Generation++
	return m, nil
}

// MarkUnfinished makes a claimed machine look like a setup that never finished, so that the next cleanup removes it.
func (s *Store) MarkUnfinished(ctx context.Context, m Machine) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE machines SET status = 'provisioning', updated_at = ?
WHERE user_sub = ? AND machine_id = ? AND generation = ?
`, nowISO(), m.UserSub, m.MachineID, m.Generation)
	return err
}

// DeleteInactive forgets machines that were disconnected before cutoff, then accounts without machines.
// Bans and custom limits stay, because they are decisions about the account.
func (s *Store) DeleteInactive(ctx context.Context, cutoff time.Time) (int64, error) {
	before := cutoff.UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `
DELETE FROM machines
WHERE status IN ('released', 'revoked') AND tunnel_id = '' AND dns_record_id = '' AND updated_at < ?
`, before); err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM users
WHERE updated_at < ? AND disabled_at = '' AND deleting_at = '' AND max_machines IS NULL
  AND NOT EXISTS (SELECT 1 FROM machines WHERE user_sub = google_sub)
`, before)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
