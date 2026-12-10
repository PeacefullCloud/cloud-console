package database

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/peaceful/cloud-console/internal/models"
)

// CreateAPIToken inserts a hashed API token and returns its metadata.
func (d *DB) CreateAPIToken(userID int64, name, tokenHash, tokenPrefix, scope string, expiresAt *time.Time) (*models.APIToken, error) {
	var exp any
	if expiresAt != nil {
		exp = expiresAt.UTC().Format(timeLayout)
	}
	res, err := d.sql.Exec(`
		INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, scope, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		userID, name, tokenHash, tokenPrefix, scope, exp,
	)
	if err != nil {
		return nil, fmt.Errorf("insert api token: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return d.GetAPIToken(id)
}

// GetAPIToken loads a single API token by id.
func (d *DB) GetAPIToken(id int64) (*models.APIToken, error) {
	row := d.sql.QueryRow(`
		SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scope,
		       t.created_at, t.last_used_at, t.expires_at
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.id = ?`, id)
	return scanAPIToken(row)
}

// AuthenticateAPIToken resolves a hashed API token to its metadata and owner,
// rejecting expired tokens.
func (d *DB) AuthenticateAPIToken(tokenHash string) (*models.User, *models.APIToken, error) {
	now := time.Now().UTC().Format(timeLayout)
	row := d.sql.QueryRow(`
		SELECT t.id, t.user_id, t.name, t.token_prefix, t.scope,
		       t.created_at, t.last_used_at, t.expires_at,
		       u.id, u.username, u.password_hash, u.role, u.auth_method,
		       u.max_instances, u.created_at, u.last_login_at, u.totp_enabled
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?)`,
		tokenHash, now,
	)

	var tok models.APIToken
	var u models.User
	var tokCreated, tokLastUsed, tokExpires any
	var uCreated, uLastLogin any
	var totpEnabled sql.NullInt64

	err := row.Scan(
		&tok.ID, &tok.UserID, &tok.Name, &tok.TokenPrefix, &tok.Scope,
		&tokCreated, &tokLastUsed, &tokExpires,
		&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.AuthMethod,
		&u.MaxInstances, &uCreated, &uLastLogin, &totpEnabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}

	tok.Username = u.Username
	tok.CreatedAt = parseTime(tokCreated)
	tok.LastUsedAt = nullableTime(tokLastUsed)
	tok.ExpiresAt = nullableTime(tokExpires)

	u.CreatedAt = parseTime(uCreated)
	u.LastLoginAt = nullableTime(uLastLogin)
	u.TOTPEnabled = totpEnabled.Int64 == 1

	return &u, &tok, nil
}

// TouchAPIToken records when an API token was last used.
func (d *DB) TouchAPIToken(id int64) error {
	_, err := d.sql.Exec(
		`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`,
		time.Now().UTC().Format(timeLayout), id,
	)
	return err
}

// ListAPITokensForUser returns all API tokens belonging to a user, newest first.
func (d *DB) ListAPITokensForUser(userID int64) ([]models.APIToken, error) {
	rows, err := d.sql.Query(`
		SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scope,
		       t.created_at, t.last_used_at, t.expires_at
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.user_id = ?
		ORDER BY t.created_at DESC, t.id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAPITokens(rows)
}

// ListAllAPITokens returns every API token across all users, newest first.
func (d *DB) ListAllAPITokens() ([]models.APIToken, error) {
	rows, err := d.sql.Query(`
		SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scope,
		       t.created_at, t.last_used_at, t.expires_at
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		ORDER BY t.created_at DESC, t.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAPITokens(rows)
}

// DeleteAPIToken removes an API token by id.
func (d *DB) DeleteAPIToken(id int64) (bool, error) {
	res, err := d.sql.Exec(`DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteAPITokenForUser removes an API token only if it belongs to userID.
func (d *DB) DeleteAPITokenForUser(userID, id int64) (bool, error) {
	res, err := d.sql.Exec(`DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func scanAPIToken(row rowScanner) (*models.APIToken, error) {
	var t models.APIToken
	var created, lastUsed, expires any
	err := row.Scan(
		&t.ID, &t.UserID, &t.Username, &t.Name, &t.TokenPrefix, &t.Scope,
		&created, &lastUsed, &expires,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.CreatedAt = parseTime(created)
	t.LastUsedAt = nullableTime(lastUsed)
	t.ExpiresAt = nullableTime(expires)
	return &t, nil
}

func scanAPITokens(rows *sql.Rows) ([]models.APIToken, error) {
	var out []models.APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}
