package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/activity"
	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/config"
	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/database"
	consolemcp "github.com/peaceful/cloud-console/internal/mcp"
	"github.com/peaceful/cloud-console/internal/models"
)

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func setupMCPServer(t *testing.T) (ts *httptest.Server, db *database.DB, adminWrite, adminRead, opWrite string) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "mcp.db"), log)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := &config.Config{SessionTTL: 24}
	authSvc := auth.New(db, cfg, log)
	act := activity.New(db, log)

	hash, _ := auth.HashPassword("password123")
	admin, _ := db.CreateUser("admin", hash, auth.RoleAdmin)
	op, _ := db.CreateUser("alice", hash, auth.RoleOperator)
	viewer, _ := db.CreateUser("bob", hash, auth.RoleViewer)

	_ = db.SetTOTPSecret(admin.ID, "JBSWY3DPEHPK3PXP")
	_ = db.SetTOTPEnabled(admin.ID, true)
	_ = viewer

	adminWrite, _, _ = authSvc.CreateAPIToken(admin.ID, "admin-rw", auth.TokenScopeWrite, 0)
	adminRead, _, _ = authSvc.CreateAPIToken(admin.ID, "admin-ro", auth.TokenScopeRead, 0)
	opWrite, _, _ = authSvc.CreateAPIToken(op.ID, "op-rw", auth.TokenScopeWrite, 0)

	_ = db.CreateJob(&models.Job{ID: "j1", Kind: "backup.create", Target: "web-1", Status: "failed", Error: "s3 timeout", OwnerID: admin.ID})
	_ = db.CreateJob(&models.Job{ID: "j2", Kind: "instance.create", Target: "app-1", Status: "done", OwnerID: op.ID})
	_ = db.CreateJob(&models.Job{ID: "j3", Kind: "backup.create", Target: "app-1", Status: "failed", Error: "no space", OwnerID: op.ID})

	_, _ = db.CreateBackupDestination(&models.BackupDestination{
		UserID:       admin.ID,
		Name:         "offsite-s3",
		Kind:         "s3",
		RepoURL:      "s3:s3.example.com/bucket",
		RepoPassword: "super-secret-password",
		S3SecretKey:  "super-secret-key",
	})

	app := &core.App{
		Cfg:      cfg,
		DB:       db,
		Auth:     authSvc,
		Activity: act,
		Log:      log,
	}
	mcpSrv := consolemcp.New(consolemcp.Deps{
		App:     app,
		Version: "test-1.0",
	})

	ts = httptest.NewServer(mcpSrv.Handler())
	t.Cleanup(ts.Close)
	return ts, db, adminWrite, adminRead, opWrite
}

func connectMCPClient(t *testing.T, endpoint, token string) *sdkmcp.ClientSession {
	t.Helper()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	transport := &sdkmcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Transport: &bearerRoundTripper{token: token, base: http.DefaultTransport},
		},
	}
	sess, err := client.Connect(context.Background(), transport, nil)
	if err != nil {
		t.Fatalf("connect mcp client: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func firstText(t *testing.T, res *sdkmcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatalf("empty tool result content")
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", res.Content[0])
	}
	return tc.Text
}

func TestMCPUnauthenticatedRejected(t *testing.T) {
	ts, _, _, _, _ := setupMCPServer(t)
	resp, err := http.Post(ts.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /mcp, got %d", resp.StatusCode)
	}
}

func TestMCPToolsAndSecurityQueries(t *testing.T) {
	ts, _, _, adminRead, opWrite := setupMCPServer(t)

	adminSess := connectMCPClient(t, ts.URL, adminRead)
	ctx := context.Background()

	// 1. Verify expected tools are registered with annotations.
	toolsRes, err := adminSess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	byName := map[string]*sdkmcp.Tool{}
	for _, tool := range toolsRes.Tools {
		byName[tool.Name] = tool
	}
	for _, want := range []string{
		"launch_instance", "rebuild_instance", "assign_domain", "add_port_forward",
		"list_snapshots", "list_backups", "list_jobs",
		"restore_restic_snapshot", "check_backup_destination", "prune_backup_destination",
		"list_users", "user_security_audit", "delete_instance",
	} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("missing expected MCP tool %q", want)
		}
	}
	if byName["list_users"].Annotations == nil || !byName["list_users"].Annotations.ReadOnlyHint {
		t.Fatalf("expected list_users to have ReadOnlyHint=true")
	}
	if byName["delete_instance"].Annotations == nil || byName["delete_instance"].Annotations.DestructiveHint == nil || !*byName["delete_instance"].Annotations.DestructiveHint {
		t.Fatalf("expected delete_instance to have DestructiveHint=true")
	}

	// 2. list_users with without_2fa=true returns alice and bob, not admin.
	res, err := adminSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "list_users",
		Arguments: map[string]any{"without_2fa": true},
	})
	if err != nil || res.IsError {
		t.Fatalf("list_users failed: err=%v res=%+v", err, res)
	}
	var usersOut struct {
		Count int `json:"count"`
		Users []struct {
			Username    string `json:"username"`
			TOTPEnabled bool   `json:"totp_enabled"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(firstText(t, res)), &usersOut); err != nil {
		t.Fatal(err)
	}
	if usersOut.Count != 2 {
		t.Fatalf("expected 2 users without 2FA, got %d: %+v", usersOut.Count, usersOut.Users)
	}

	// 3. user_security_audit returns accurate summary.
	auditRes, err := adminSess.CallTool(ctx, &sdkmcp.CallToolParams{Name: "user_security_audit"})
	if err != nil || auditRes.IsError {
		t.Fatalf("user_security_audit failed: err=%v res=%+v", err, auditRes)
	}
	var auditOut struct {
		TotalUsers      int `json:"total_users"`
		UsersWith2FA    int `json:"users_with_2fa"`
		Without2FACount int `json:"without_2fa_count"`
	}
	if err := json.Unmarshal([]byte(firstText(t, auditRes)), &auditOut); err != nil {
		t.Fatal(err)
	}
	if auditOut.TotalUsers != 3 || auditOut.UsersWith2FA != 1 || auditOut.Without2FACount != 2 {
		t.Fatalf("unexpected audit output: %+v", auditOut)
	}

	// 4. list_jobs with status=failed returns both failed jobs for admin.
	jobsRes, err := adminSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "list_jobs",
		Arguments: map[string]any{"status": "failed"},
	})
	if err != nil || jobsRes.IsError {
		t.Fatalf("list_jobs failed: err=%v res=%+v", err, jobsRes)
	}
	var jobsOut struct {
		Count int          `json:"count"`
		Jobs  []models.Job `json:"jobs"`
	}
	_ = json.Unmarshal([]byte(firstText(t, jobsRes)), &jobsOut)
	if jobsOut.Count != 2 {
		t.Fatalf("expected 2 failed jobs, got %d", jobsOut.Count)
	}

	// 5. list_backup_destinations never leaks sealed secrets.
	destRes, err := adminSess.CallTool(ctx, &sdkmcp.CallToolParams{Name: "list_backup_destinations"})
	if err != nil || destRes.IsError {
		t.Fatalf("list_backup_destinations failed: err=%v", err)
	}
	destText := firstText(t, destRes)
	if strings.Contains(destText, "super-secret") {
		t.Fatalf("backup destination response leaked secret: %s", destText)
	}

	// 6. Read-only token is rejected on write tools.
	writeRes, err := adminSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "delete_instance",
		Arguments: map[string]any{"name": "web-1"},
	})
	if err == nil && !writeRes.IsError {
		t.Fatalf("expected read-only token to be denied on delete_instance")
	}

	// 7. Operator token is denied on admin-only list_users and scoped on list_jobs.
	opSess := connectMCPClient(t, ts.URL, opWrite)
	opUsersRes, err := opSess.CallTool(ctx, &sdkmcp.CallToolParams{Name: "list_users"})
	if err == nil && !opUsersRes.IsError {
		t.Fatalf("expected operator to be denied on list_users")
	}

	opJobsRes, err := opSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "list_jobs",
		Arguments: map[string]any{"status": "failed"},
	})
	if err != nil || opJobsRes.IsError {
		t.Fatalf("operator list_jobs failed: err=%v", err)
	}
	var opJobsOut struct {
		Count int          `json:"count"`
		Jobs  []models.Job `json:"jobs"`
	}
	_ = json.Unmarshal([]byte(firstText(t, opJobsRes)), &opJobsOut)
	if opJobsOut.Count != 1 || opJobsOut.Jobs[0].ID != "j3" {
		t.Fatalf("expected only operator failed job j3, got %+v", opJobsOut.Jobs)
	}
}
