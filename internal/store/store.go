package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/InfraSecID/yara-registry-scanner/internal/scanner"
	"github.com/mattn/go-sqlite3"
)

var ErrNotFound = errors.New("record not found")
var ErrLastAdmin = errors.New("cannot remove the last active administrator")
var ErrConflict = errors.New("record already exists")

type Store struct {
	db *sql.DB
}

type User struct {
	ID           int64
	Username     string
	Email        string
	Role         string
	PasswordHash string
	OIDCSubject  string
	Disabled     bool
	CreatedAt    time.Time
}

type Scan struct {
	ID          string
	Image       string
	Status      string
	RequestedBy string
	CreatedAt   time.Time
	StartedAt   *time.Time
	FinishedAt  *time.Time
	Error       string
	Result      *scanner.ScanResult
}

type Session struct {
	User      User
	CSRFToken string
	ExpiresAt time.Time
}

func Open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL")
	if err != nil {
		return nil, fmt.Errorf("open scanner database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect scanner database: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
  password_hash TEXT NOT NULL DEFAULT '',
  oidc_subject TEXT NOT NULL DEFAULT '',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_subject_idx
  ON users(oidc_subject) WHERE oidc_subject <> '';
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  image TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'failed')),
  requested_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error TEXT NOT NULL DEFAULT '',
  result_json BLOB
);
CREATE INDEX IF NOT EXISTS scans_created_idx ON scans(created_at DESC);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("migrate scanner database: %w", err)
	}
	return nil
}

func (s *Store) EnsureBootstrapAdmin(ctx context.Context, username, passwordHash string) error {
	if username == "" || passwordHash == "" {
		return errors.New("bootstrap admin username and password are required")
	}
	var users int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if users != 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users(username, role, password_hash, created_at) VALUES(?, 'admin', ?, ?)`,
		username, passwordHash, timestamp(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("create bootstrap admin: %w", err)
	}
	return nil
}

func (s *Store) CreateUser(ctx context.Context, username, email, role, passwordHash, subject string) (User, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `INSERT INTO users(username, email, role, password_hash, oidc_subject, created_at)
VALUES(?, ?, ?, ?, ?, ?)`, username, email, role, passwordHash, subject, timestamp(now))
	if err != nil {
		var sqliteErr sqlite3.Error
		if errors.As(err, &sqliteErr) && sqliteErr.Code == sqlite3.ErrConstraint {
			return User{}, fmt.Errorf("%w: %v", ErrConflict, err)
		}
		return User{}, fmt.Errorf("create user: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, fmt.Errorf("read new user id: %w", err)
	}
	return User{ID: id, Username: username, Email: email, Role: role, PasswordHash: passwordHash, OIDCSubject: subject, CreatedAt: now}, nil
}

func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, email, role, password_hash, oidc_subject, disabled, created_at
FROM users WHERE username = ? COLLATE NOCASE`, username))
}

func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, email, role, password_hash, oidc_subject, disabled, created_at
FROM users WHERE id = ?`, id))
}

func (s *Store) UserByOIDCSubject(ctx context.Context, subject string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, email, role, password_hash, oidc_subject, disabled, created_at
FROM users WHERE oidc_subject = ?`, subject))
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, email, role, password_hash, oidc_subject, disabled, created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	return users, nil
}

func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin role update: %w", err)
	}
	defer tx.Rollback()
	var currentRole string
	var disabled bool
	if err := tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE id = ?`, id).Scan(&currentRole, &disabled); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("read current user role: %w", err)
	}
	if currentRole == "admin" && role != "admin" && !disabled {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&count); err != nil {
			return fmt.Errorf("count active administrators: %w", err)
		}
		if count <= 1 {
			return ErrLastAdmin
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, role, id)
	if err != nil {
		return fmt.Errorf("update user role: %w", err)
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit role update: %w", err)
	}
	return nil
}

func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin status update: %w", err)
	}
	defer tx.Rollback()
	var role string
	var wasDisabled bool
	if err := tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE id = ?`, id).Scan(&role, &wasDisabled); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("read current user status: %w", err)
	}
	if role == "admin" && !wasDisabled && disabled {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&count); err != nil {
			return fmt.Errorf("count active administrators: %w", err)
		}
		if count <= 1 {
			return ErrLastAdmin
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, disabled, id)
	if err != nil {
		return fmt.Errorf("update user status: %w", err)
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
			return fmt.Errorf("revoke disabled user's sessions: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit status update: %w", err)
	}
	return nil
}

func (s *Store) SetPasswordHash(ctx context.Context, id int64, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin password update: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id)
	if err != nil {
		return fmt.Errorf("update password hash: %w", err)
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return fmt.Errorf("revoke sessions after password update: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit password update: %w", err)
	}
	return nil
}

func (s *Store) ActiveAdminCount(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count active administrators: %w", err)
	}
	return count, nil
}

func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, csrf string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at, created_at) VALUES(?, ?, ?, ?, ?)`,
		tokenHash, userID, csrf, timestamp(expires.UTC()), timestamp(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	return nil
}

func (s *Store) SessionByToken(ctx context.Context, tokenHash string) (Session, error) {
	var out Session
	var created, expires string
	var disabled bool
	err := s.db.QueryRowContext(ctx, `SELECT u.id, u.username, u.email, u.role, u.password_hash, u.oidc_subject, u.disabled, u.created_at,
s.csrf_token, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id
WHERE s.token_hash = ?`, tokenHash).Scan(
		&out.User.ID, &out.User.Username, &out.User.Email, &out.User.Role, &out.User.PasswordHash, &out.User.OIDCSubject, &disabled, &created, &out.CSRFToken, &expires)
	if errors.Is(err, sql.ErrNoRows) || disabled {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("read session: %w", err)
	}
	out.User.Disabled = disabled
	out.User.CreatedAt, err = parseTimestamp(created)
	if err != nil {
		return Session{}, err
	}
	out.ExpiresAt, err = parseTimestamp(expires)
	if err != nil {
		return Session{}, err
	}
	if !out.ExpiresAt.After(time.Now()) {
		_ = s.DeleteSession(ctx, tokenHash)
		return Session{}, ErrNotFound
	}
	return out, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func (s *Store) CreateScan(ctx context.Context, id, image, requestedBy string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO scans(id, image, status, requested_by, created_at) VALUES(?, ?, 'queued', ?, ?)`,
		id, image, requestedBy, timestamp(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("create scan record: %w", err)
	}
	return nil
}

func (s *Store) SetScanRunning(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'`,
		timestamp(time.Now().UTC()), id)
	if err != nil {
		return fmt.Errorf("mark scan running: %w", err)
	}
	return requireRowsAffected(res)
}

func (s *Store) CompleteScan(ctx context.Context, id string, result *scanner.ScanResult) error {
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode scan result: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status = 'completed', finished_at = ?, result_json = ?, error = '' WHERE id = ?`,
		timestamp(time.Now().UTC()), data, id)
	if err != nil {
		return fmt.Errorf("save scan result: %w", err)
	}
	return requireRowsAffected(res)
}

func (s *Store) FailScan(ctx context.Context, id string, publicError string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scans SET status = 'failed', finished_at = ?, error = ? WHERE id = ?`,
		timestamp(time.Now().UTC()), publicError, id)
	if err != nil {
		return fmt.Errorf("save scan failure: %w", err)
	}
	return requireRowsAffected(res)
}

func (s *Store) ScanByID(ctx context.Context, id string) (Scan, error) {
	var out Scan
	var created, started, finished sql.NullString
	var result []byte
	err := s.db.QueryRowContext(ctx, `SELECT id, image, status, requested_by, created_at, started_at, finished_at, error, result_json
FROM scans WHERE id = ?`, id).Scan(&out.ID, &out.Image, &out.Status, &out.RequestedBy, &created, &started, &finished, &out.Error, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return Scan{}, ErrNotFound
	}
	if err != nil {
		return Scan{}, fmt.Errorf("read scan: %w", err)
	}
	out.CreatedAt, err = parseTimestamp(created.String)
	if err != nil {
		return Scan{}, err
	}
	if started.Valid {
		t, err := parseTimestamp(started.String)
		if err != nil {
			return Scan{}, err
		}
		out.StartedAt = &t
	}
	if finished.Valid {
		t, err := parseTimestamp(finished.String)
		if err != nil {
			return Scan{}, err
		}
		out.FinishedAt = &t
	}
	if len(result) > 0 {
		var decoded scanner.ScanResult
		if err := json.Unmarshal(result, &decoded); err != nil {
			return Scan{}, fmt.Errorf("decode scan result: %w", err)
		}
		out.Result = &decoded
	}
	return out, nil
}

func (s *Store) ListScans(ctx context.Context, limit, offset int) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, image, status, requested_by, created_at, started_at, finished_at, error, result_json
FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list scans: %w", err)
	}
	defer rows.Close()
	var scans []Scan
	for rows.Next() {
		var item Scan
		var created, started, finished sql.NullString
		var result []byte
		if err := rows.Scan(&item.ID, &item.Image, &item.Status, &item.RequestedBy, &created, &started, &finished, &item.Error, &result); err != nil {
			return nil, fmt.Errorf("read scan row: %w", err)
		}
		item.CreatedAt, err = parseTimestamp(created.String)
		if err != nil {
			return nil, err
		}
		if started.Valid {
			t, err := parseTimestamp(started.String)
			if err != nil {
				return nil, err
			}
			item.StartedAt = &t
		}
		if finished.Valid {
			t, err := parseTimestamp(finished.String)
			if err != nil {
				return nil, err
			}
			item.FinishedAt = &t
		}
		if len(result) > 0 {
			var decoded scanner.ScanResult
			if err := json.Unmarshal(result, &decoded); err != nil {
				return nil, fmt.Errorf("decode scan result: %w", err)
			}
			item.Result = &decoded
		}
		scans = append(scans, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scans: %w", err)
	}
	return scans, nil
}

func (s *Store) ListIncompleteScans(ctx context.Context) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, image, status, requested_by, created_at, started_at, finished_at, error, result_json
FROM scans WHERE status IN ('queued', 'running') ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("list incomplete scans: %w", err)
	}
	defer rows.Close()
	var scans []Scan
	for rows.Next() {
		var item Scan
		var created, started, finished sql.NullString
		var result []byte
		if err := rows.Scan(&item.ID, &item.Image, &item.Status, &item.RequestedBy, &created, &started, &finished, &item.Error, &result); err != nil {
			return nil, fmt.Errorf("read incomplete scan: %w", err)
		}
		item.CreatedAt, err = parseTimestamp(created.String)
		if err != nil {
			return nil, err
		}
		scans = append(scans, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate incomplete scans: %w", err)
	}
	return scans, nil
}

func (s *Store) RequeueInterruptedScans(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET status = 'queued', started_at = NULL, finished_at = NULL, error = ''
WHERE status IN ('queued', 'running')`)
	if err != nil {
		return fmt.Errorf("requeue interrupted scans: %w", err)
	}
	return nil
}

func (s *Store) AddAuditEvent(ctx context.Context, actor, action, target string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events(actor, action, target, created_at) VALUES(?, ?, ?, ?)`,
		actor, action, target, timestamp(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(row rowScanner) (User, error) {
	var u User
	var disabled bool
	var created string
	err := row.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.PasswordHash, &u.OIDCSubject, &disabled, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("read user: %w", err)
	}
	u.Disabled = disabled
	u.CreatedAt, err = parseTimestamp(created)
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func requireRowsAffected(result sql.Result) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func timestamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTimestamp(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse database timestamp: %w", err)
	}
	return t, nil
}
