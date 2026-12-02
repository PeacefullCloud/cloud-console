package web

import (
	"bytes"
	"encoding/csv"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pkg/sftp"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/models"
)

func TestMiddlewareAuthBeforeCSRFAndMaxBody(t *testing.T) {
	s := newLoginServer(t)
	h := s.Handler(http.FileServerFS(fstest.MapFS{}))

	// 1. Unauthenticated POST to a protected route with no CSRF token must be
	// rejected by withAuth (303 -> /login), NOT by withCSRF (403).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/instances", strings.NewReader("name=test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("unauthenticated POST status = %d location = %q, want 303 -> /login", rec.Code, rec.Header().Get("Location"))
	}

	// 2. Oversized POST body on a public POST route must fail with 413 Request
	// Entity Too Large instead of buffering unbounded memory.
	huge := strings.Repeat("a", maxRequestBodyBytes+1024)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username="+huge))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(&http.Cookie{Name: csrfCookie, Value: strings.Repeat("c", 40)})
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST status = %d, want 413", rec2.Code)
	}
}

func TestTLSAskRestrictedToLoopback(t *testing.T) {
	s := newLoginServer(t)
	if _, err := s.App.DB.CreateDomain("vm1", "ok.example.com", 80); err != nil {
		t.Fatal(err)
	}

	// Non-loopback caller must be rejected even for an existing domain.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/internal/tls-check?domain=ok.example.com", nil)
	req.RemoteAddr = "203.0.113.55:44321"
	s.handleTLSAsk(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback tls-check status = %d, want 403", rec.Code)
	}

	// Loopback caller succeeds for a known domain.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/internal/tls-check?domain=ok.example.com", nil)
	req2.RemoteAddr = "127.0.0.1:44321"
	s.handleTLSAsk(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("loopback tls-check status = %d, want 200", rec2.Code)
	}
}

func TestSSOStartRateLimit(t *testing.T) {
	s := newLoginServer(t)
	for i := 0; i < ssoStartMaxPerIP; i++ {
		if !s.allowSSOStart("198.51.100.7") {
			t.Fatalf("attempt %d unexpectedly rate-limited", i+1)
		}
	}
	if s.allowSSOStart("198.51.100.7") {
		t.Fatal("expected attempt over ssoStartMaxPerIP to be blocked")
	}
	if !s.allowSSOStart("198.51.100.8") {
		t.Fatal("different IP should not be affected")
	}
}

func TestRendererBuffersBeforeWriteHeaderAndHidesInternalError(t *testing.T) {
	s := newLoginServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	// Rendering an unknown page fails; response must be 500 with generic message,
	// never 200 with a raw template error appended.
	s.render(rec, req, "nonexistent-page-xyz", http.StatusOK, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "template error:") {
		t.Fatalf("response leaked internal template error: %q", rec.Body.String())
	}
}

func TestActivityExportKeysetPagination(t *testing.T) {
	s := newLoginServer(t)
	admin, err := s.App.DB.CreateUser("admin", "pw", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := s.App.DB.LogActivity(admin.ID, "admin", "Action", "vm", "detail", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	// Verify ListActivityBefore pages cleanly with small page size.
	seen := map[int64]bool{}
	var before int64
	total := 0
	for {
		rows, err := s.App.DB.ListActivityBefore(before, 5)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if seen[r.ID] {
				t.Fatalf("duplicate activity ID %d across keyset pages", r.ID)
			}
			seen[r.ID] = true
			total++
		}
		if len(rows) < 5 {
			break
		}
		before = rows[len(rows)-1].ID
	}
	if total != 12 {
		t.Fatalf("keyset walk saw %d rows, want 12", total)
	}

	// Verify CSV endpoint exports all 12 rows + header.
	rec := httptest.NewRecorder()
	req := requestAs(strptr(auth.RoleAdmin))
	s.handleActivityExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d, want 200", rec.Code)
	}
	recs, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 13 {
		t.Fatalf("CSV rows = %d, want 13 (header + 12)", len(recs))
	}
}

func TestBackupsTemplateRendersNoticeAndRedactsError(t *testing.T) {
	renderer := newTestRenderer(t)
	data := backupsData{
		baseData: baseData{
			Title:  "Backups",
			Nav:    "backups",
			CSRF:   "tok",
			User:   &models.User{ID: 1, Username: "alice", Role: auth.RoleOperator},
			Notice: "Destination added.",
		},
		BackupJobs: []models.Job{
			{
				ID:     "job-1",
				Kind:   "restic.backup",
				Target: "vm1",
				Status: "failed",
				Error:  "s3 upload failed: dial tcp 10.20.30.40:9000: connection refused",
			},
		},
		Backups: []backups.Backup{
			{
				Name:         "bak-1",
				InstanceName: "vm1",
				Error:        "incus failure at /var/lib/incus/storage-pools/default",
			},
		},
	}
	rec := httptest.NewRecorder()
	if err := renderer.Render(rec, http.StatusOK, "backups", data); err != nil {
		t.Fatal(err)
	}
	out := rec.Body.String()
	if !strings.Contains(out, "Destination added.") {
		t.Error("backups.html did not render .Notice flash message")
	}
	if strings.Contains(out, "10.20.30.40") {
		t.Error("backups.html leaked internal IP address from backup job .Error")
	}
	if strings.Contains(out, "/var/lib/incus") {
		t.Error("backups.html leaked host path from backup .Error")
	}
}

func TestSFTPResolveBlocksSymlinkParentEscapeForNonExistentTarget(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home", "ubuntu")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	// Create a symlink inside home pointing outside home.
	if err := os.Symlink(outside, filepath.Join(home, "escape")); err != nil {
		t.Fatal(err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{c2sR, s2cW})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()

	client, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c2sW.Close()
		_ = s2cW.Close()
		_ = srv.Close()
		_ = client.Close()
	}()

	sess := &sftpSession{client: client, root: home}

	// Non-existent target under a symlinked parent pointing outside root MUST be blocked.
	if got, err := sess.resolve(filepath.Join(home, "escape", "newfile.txt")); err == nil {
		t.Fatalf("resolve allowed symlink parent escape: got %q, want error", got)
	}
	if got, err := sess.resolve(filepath.Join(home, "escape", "sub", "deep.txt")); err == nil {
		t.Fatalf("resolve allowed nested symlink parent escape: got %q, want error", got)
	}

	// Legitimate non-existent target inside home MUST succeed.
	got, err := sess.resolve(filepath.Join(home, "newdir", "file.txt"))
	if err != nil {
		t.Fatalf("resolve rejected valid non-existent path inside home: %v", err)
	}
	want := filepath.Join(home, "newdir", "file.txt")
	if got != want {
		t.Fatalf("resolve = %q, want %q", got, want)
	}
}
