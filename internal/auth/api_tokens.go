package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/models"
)

// API token scopes.
const (
	TokenScopeRead  = "read"
	TokenScopeWrite = "write"

	apiTokenPrefix    = "pcc_"
	apiTokenTouchStep = time.Minute
)

// ErrInvalidAPIToken is returned when a bearer token is missing, malformed,
// revoked, or expired.
var ErrInvalidAPIToken = errors.New("invalid or expired API token")

// CreateAPIToken mints a new per-user API token. The raw secret is returned
// once and only its SHA-256 hash is persisted.
func (s *Service) CreateAPIToken(userID int64, name, scope string, ttl time.Duration) (string, *models.APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return "", nil, fmt.Errorf("token name must be between 1 and 80 characters")
	}

	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = TokenScopeWrite
	}
	if scope != TokenScopeRead && scope != TokenScopeWrite {
		return "", nil, fmt.Errorf("invalid token scope %q (must be read or write)", scope)
	}

	user, err := s.db.GetUser(userID)
	if err != nil {
		return "", nil, err
	}
	// Viewers cannot hold write-scoped tokens.
	if !CanWrite(user.Role) {
		scope = TokenScopeRead
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate api token: %w", err)
	}
	raw := apiTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix := raw[:12]
	hash := HashToken(raw)

	var expiresAt *time.Time
	if ttl > 0 {
		t := s.clock().UTC().Add(ttl)
		expiresAt = &t
	}

	tok, err := s.db.CreateAPIToken(userID, name, hash, prefix, scope, expiresAt)
	if err != nil {
		return "", nil, err
	}
	return raw, tok, nil
}

// AuthenticateAPIToken validates a raw bearer token and returns the owning
// user and token metadata.
func (s *Service) AuthenticateAPIToken(raw string) (*models.User, *models.APIToken, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, apiTokenPrefix) || len(raw) < 20 {
		return nil, nil, ErrInvalidAPIToken
	}

	user, tok, err := s.db.AuthenticateAPIToken(HashToken(raw))
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, nil, ErrInvalidAPIToken
		}
		return nil, nil, err
	}

	// Debounce last_used_at writes so concurrent API calls do not contend on
	// SQLite's single writer connection.
	now := s.clock()
	shouldTouch := false
	s.touchMu.Lock()
	if last, ok := s.tokenTouch[tok.ID]; !ok || now.Sub(last) >= apiTokenTouchStep {
		s.tokenTouch[tok.ID] = now
		shouldTouch = true
	}
	s.touchMu.Unlock()
	if shouldTouch {
		if err := s.db.TouchAPIToken(tok.ID); err != nil {
			s.log.Warn("could not update api token last_used_at", "id", tok.ID, "err", err)
		}
	}

	return user, tok, nil
}

// CanTokenWrite reports whether the user + token pair permits mutating calls.
func CanTokenWrite(user *models.User, tok *models.APIToken) bool {
	if user == nil || !CanWrite(user.Role) {
		return false
	}
	return tok != nil && tok.CanWrite()
}
