// Package api provides the console's JSON REST API (/api/v1/*) built on the
// Go standard library net/http router, plus shared Bearer authentication used
// by both the REST API and the MCP server.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/models"
)

// Principal is the authenticated caller attached to a REST API or MCP request.
type Principal struct {
	User  *models.User
	Token *models.APIToken
	Scope models.Scope
}

// CanWrite reports whether both the user's role and the token's scope allow
// mutating operations.
func (p Principal) CanWrite() bool {
	return auth.CanTokenWrite(p.User, p.Token)
}

// CanAdmin reports whether the caller is an administrator.
func (p Principal) CanAdmin() bool {
	return p.User != nil && auth.CanAdmin(p.User.Role)
}

// CanAdminWrite reports whether the caller is an administrator presenting a
// write-scoped token.
func (p Principal) CanAdminWrite() bool {
	return p.CanAdmin() && p.CanWrite()
}

// Username returns the caller's username, or empty string if unauthenticated.
func (p Principal) Username() string {
	if p.User == nil {
		return ""
	}
	return p.User.Username
}

type principalKey struct{}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && p.User != nil && p.Token != nil
}

// BearerAuth validates the Authorization: Bearer <token> header and attaches
// the resulting Principal to the request context.
func BearerAuth(authSvc *auth.Service, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := extractBearer(r.Header.Get("Authorization"))
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloud-console"`)
			WriteError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid Authorization: Bearer token")
			return
		}

		user, tok, err := authSvc.AuthenticateAPIToken(raw)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloud-console", error="invalid_token"`)
			WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API token")
			return
		}

		p := Principal{
			User:  user,
			Token: tok,
			Scope: models.Scope{
				UserID: user.ID,
				Admin:  auth.CanAdmin(user.Role),
			},
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

func extractBearer(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) < 8 || !strings.EqualFold(header[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	return tok, tok != ""
}

// ErrorEnvelope is the consistent JSON error response returned by /api/v1/*.
type ErrorEnvelope struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// WriteJSON encodes v as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// WriteError writes a structured JSON error response.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	WriteJSON(w, status, ErrorEnvelope{Error: msg, Code: code})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("request body is empty")
		}
		return err
	}
	return nil
}
