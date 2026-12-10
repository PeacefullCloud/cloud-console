package auth_test

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/config"
	"github.com/peaceful/cloud-console/internal/database"
)

func openTestAuth(t *testing.T) (*database.DB, *auth.Service) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"), log)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc := auth.New(db, &config.Config{SessionTTL: 24}, log)
	return db, svc
}

func TestAPITokenLifecycle(t *testing.T) {
	db, svc := openTestAuth(t)

	hash, err := auth.HashPassword("password123")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := db.CreateUser("alice", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := db.CreateUser("bob", hash, auth.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	raw, tok, err := svc.CreateAPIToken(admin.ID, "ci-deploy", auth.TokenScopeWrite, 24*time.Hour)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if !strings.HasPrefix(raw, "pcc_") {
		t.Fatalf("expected pcc_ prefix, got %q", raw)
	}
	if tok.TokenPrefix != raw[:12] {
		t.Fatalf("prefix mismatch: got %q want %q", tok.TokenPrefix, raw[:12])
	}
	if !tok.CanWrite() {
		t.Fatalf("expected write scope")
	}

	// Authenticate with valid token.
	gotUser, gotTok, err := svc.AuthenticateAPIToken(raw)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if gotUser.ID != admin.ID || gotTok.ID != tok.ID {
		t.Fatalf("unexpected principal: user=%d tok=%d", gotUser.ID, gotTok.ID)
	}
	if !auth.CanTokenWrite(gotUser, gotTok) {
		t.Fatalf("expected CanTokenWrite=true for admin+write")
	}

	// Tampered token fails.
	if _, _, err := svc.AuthenticateAPIToken(raw + "x"); err == nil {
		t.Fatalf("expected tampered token to fail")
	}

	// Viewer cannot obtain write scope even if requested.
	_, vTok, err := svc.CreateAPIToken(viewer.ID, "readonly", auth.TokenScopeWrite, 0)
	if err != nil {
		t.Fatalf("create viewer token: %v", err)
	}
	if vTok.Scope != auth.TokenScopeRead {
		t.Fatalf("expected viewer token scope forced to read, got %q", vTok.Scope)
	}

	// Revoking token invalidates it immediately.
	deleted, err := db.DeleteAPITokenForUser(admin.ID, tok.ID)
	if err != nil || !deleted {
		t.Fatalf("delete token: deleted=%v err=%v", deleted, err)
	}
	if _, _, err := svc.AuthenticateAPIToken(raw); err == nil {
		t.Fatalf("expected revoked token to fail")
	}
}

func TestAPITokenExpired(t *testing.T) {
	db, svc := openTestAuth(t)

	hash, _ := auth.HashPassword("password123")
	admin, err := db.CreateUser("alice", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	past := time.Now().UTC().Add(-time.Hour)
	raw := "pcc_expiredtokenvalue12345678901234567890"
	_, err = db.CreateAPIToken(admin.ID, "expired", auth.HashToken(raw), raw[:12], auth.TokenScopeRead, &past)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AuthenticateAPIToken(raw); err == nil {
		t.Fatalf("expected expired token to be rejected")
	}
}
