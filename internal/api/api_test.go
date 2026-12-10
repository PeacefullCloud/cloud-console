package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peaceful/cloud-console/internal/activity"
	"github.com/peaceful/cloud-console/internal/api"
	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/config"
	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/sshkeys"
)

type testEnv struct {
	db            *database.DB
	authSvc       *auth.Service
	handler       http.Handler
	admin         *models.User
	operator      *models.User
	adminWriteTok string
	adminReadTok  string
	opWriteTok    string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "api.db"), log)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := &config.Config{SessionTTL: 24}
	authSvc := auth.New(db, cfg, log)
	act := activity.New(db, log)

	hash, _ := auth.HashPassword("password123")
	admin, err := db.CreateUser("admin", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	op, err := db.CreateUser("operator", hash, auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	// Enable 2FA for admin, leave operator without 2FA.
	if err := db.SetTOTPSecret(admin.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetTOTPEnabled(admin.ID, true); err != nil {
		t.Fatal(err)
	}

	adminWrite, _, err := authSvc.CreateAPIToken(admin.ID, "admin-rw", auth.TokenScopeWrite, 0)
	if err != nil {
		t.Fatal(err)
	}
	adminRead, _, err := authSvc.CreateAPIToken(admin.ID, "admin-ro", auth.TokenScopeRead, 0)
	if err != nil {
		t.Fatal(err)
	}
	opWrite, _, err := authSvc.CreateAPIToken(op.ID, "op-rw", auth.TokenScopeWrite, 0)
	if err != nil {
		t.Fatal(err)
	}

	app := &core.App{
		Cfg:      cfg,
		DB:       db,
		Auth:     authSvc,
		Activity: act,
		Log:      log,
	}
	srv := api.New(api.Deps{
		App:     app,
		Version: "test",
	})

	return &testEnv{
		db:            db,
		authSvc:       authSvc,
		handler:       srv.Handler(),
		admin:         admin,
		operator:      op,
		adminWriteTok: adminWrite,
		adminReadTok:  adminRead,
		opWriteTok:    opWrite,
	}
}

func (e *testEnv) do(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestRESTAuthAndMe(t *testing.T) {
	env := newTestEnv(t)

	// Missing token -> 401.
	if rec := env.do(t, "GET", "/api/v1/me", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	// Bad token -> 401.
	if rec := env.do(t, "GET", "/api/v1/me", "pcc_invalidtokenvalue1234567890", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad token, got %d", rec.Code)
	}
	// Valid token -> 200 with user info.
	rec := env.do(t, "GET", "/api/v1/me", env.adminWriteTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		User api.UserView `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.User.Username != "admin" || !payload.User.TOTPEnabled {
		t.Fatalf("unexpected user: %+v", payload.User)
	}
}

func TestRESTUsersAnd2FAFilter(t *testing.T) {
	env := newTestEnv(t)

	// Operator cannot list users.
	if rec := env.do(t, "GET", "/api/v1/users", env.opWriteTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d", rec.Code)
	}

	// Read-only admin can filter users without 2FA.
	rec := env.do(t, "GET", "/api/v1/users?totp_enabled=false", env.adminReadTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var res struct {
		Users []api.UserView `json:"users"`
		Count int            `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Users[0].Username != "operator" {
		t.Fatalf("expected only operator without 2FA, got %+v", res.Users)
	}

	// Read-only admin cannot create a user.
	rec = env.do(t, "POST", "/api/v1/users", env.adminReadTok, map[string]any{
		"username": "charlie", "password": "password123", "role": "viewer",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only token creating user, got %d", rec.Code)
	}

	// Write admin can create a user.
	rec = env.do(t, "POST", "/api/v1/users", env.adminWriteTok, map[string]any{
		"username": "charlie", "password": "password123", "role": "viewer",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating user, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRESTJobsFilterAndTenantIsolation(t *testing.T) {
	env := newTestEnv(t)

	_ = env.db.CreateJob(&models.Job{ID: "job-admin-fail", Kind: "backup.create", Target: "admin-vm", Status: "failed", Error: "disk full", OwnerID: env.admin.ID})
	_ = env.db.CreateJob(&models.Job{ID: "job-op-fail", Kind: "instance.create", Target: "op-vm", Status: "failed", Error: "quota", OwnerID: env.operator.ID})
	_ = env.db.CreateJob(&models.Job{ID: "job-op-done", Kind: "instance.create", Target: "op-vm", Status: "done", OwnerID: env.operator.ID})

	// Admin sees both failed jobs.
	rec := env.do(t, "GET", "/api/v1/jobs?status=failed", env.adminReadTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var adminRes struct {
		Jobs  []models.Job `json:"jobs"`
		Count int          `json:"count"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &adminRes)
	if adminRes.Count != 2 {
		t.Fatalf("expected 2 failed jobs for admin, got %d", adminRes.Count)
	}

	// Operator sees only their own failed job.
	rec = env.do(t, "GET", "/api/v1/jobs?status=failed", env.opWriteTok, nil)
	var opRes struct {
		Jobs  []models.Job `json:"jobs"`
		Count int          `json:"count"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &opRes)
	if opRes.Count != 1 || opRes.Jobs[0].ID != "job-op-fail" {
		t.Fatalf("expected only op failed job, got %+v", opRes.Jobs)
	}

	// Operator cannot fetch admin's job directly.
	if rec := env.do(t, "GET", "/api/v1/jobs/job-admin-fail", env.opWriteTok, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant job, got %d", rec.Code)
	}
}

func TestRESTTokensAndSSHKeys(t *testing.T) {
	env := newTestEnv(t)

	// Create a token via REST API.
	rec := env.do(t, "POST", "/api/v1/tokens", env.opWriteTok, map[string]any{
		"name": "mcp-client", "scope": "read", "expires_days": 30,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token     models.APIToken `json:"token"`
		Plaintext string          `json:"plaintext"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Plaintext == "" || created.Token.Scope != "read" {
		t.Fatalf("unexpected token response: %+v", created)
	}

	// New token works for GET /api/v1/images.
	if r := env.do(t, "GET", "/api/v1/images", created.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 with new token, got %d", r.Code)
	}

	// Add SSH key via REST API.
	pub, _, _, err := sshkeys.Generate("test@host")
	if err != nil {
		t.Fatal(err)
	}
	if r := env.do(t, "POST", "/api/v1/ssh-keys", env.opWriteTok, map[string]any{
		"name": "laptop", "public_key": pub,
	}); r.Code != http.StatusCreated {
		t.Fatalf("expected 201 adding ssh key, got %d: %s", r.Code, r.Body.String())
	}
}

func TestRESTUserSecurityAuditAndJobSSEStream(t *testing.T) {
	env := newTestEnv(t)

	// 1. Admin security audit endpoint.
	rec := env.do(t, "GET", "/api/v1/users/security-audit", env.adminReadTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for security audit, got %d: %s", rec.Code, rec.Body.String())
	}
	var audit api.UserSecurityAudit
	if err := json.Unmarshal(rec.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	if audit.TotalUsers != 2 || audit.UsersWith2FA != 1 || audit.Without2FACount != 1 {
		t.Fatalf("unexpected security audit: %+v", audit)
	}

	// Operator denied on security audit.
	if r := env.do(t, "GET", "/api/v1/users/security-audit", env.opWriteTok, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator security audit, got %d", r.Code)
	}

	// 2. SSE job stream for a terminal job emits event: done immediately.
	_ = env.db.CreateJob(&models.Job{ID: "job-sse-1", Kind: "instance.create", Target: "demo", Status: "done", Progress: 100, Message: "Ready", OwnerID: env.admin.ID})
	rec = env.do(t, "GET", "/api/v1/jobs/job-sse-1/stream", env.adminReadTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for SSE stream, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "event: done") || !strings.Contains(body, `"ID":"job-sse-1"`) {
		t.Fatalf("unexpected SSE body: %q", body)
	}

	// Cross-tenant SSE stream returns 404.
	if r := env.do(t, "GET", "/api/v1/jobs/job-sse-1/stream", env.opWriteTok, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant SSE stream, got %d", r.Code)
	}
}
