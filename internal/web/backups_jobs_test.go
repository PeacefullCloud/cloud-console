package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/models"
)

// The Backups page job card is rendered from the jobs table, so a finished or
// failed job stays visible after navigation. Tenants must only see their own.
func TestBackupJobsPartialShowsPersistedStatus(t *testing.T) {
	s := newTestServer(t)
	s.Renderer = newTestRenderer(t)

	alice, err := s.App.DB.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.App.DB.CreateUser("bob", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	for _, j := range []models.Job{
		{ID: "mine", Kind: "restic.backup", Target: "my-box", OwnerID: alice.ID,
			Status: "queued", Progress: 0, Message: "Queued", CreatedAt: now},
		{ID: "theirs", Kind: "restic.backup", Target: "other-box", OwnerID: bob.ID,
			Status: "done", Progress: 100, Message: "Completed", CreatedAt: now},
	} {
		if err := s.App.DB.CreateJob(&j); err != nil {
			t.Fatal(err)
		}
	}
	// FinishJob is what records the stored error for a failed job.
	if err := s.App.DB.FinishJob("mine", "failed", "Failed", "authentication failed"); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.handleBackupJobs(rec, tenantRequest(http.MethodGet, "/backups/jobs", alice))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Restic backup") || !strings.Contains(body, "my-box") || !strings.Contains(body, "authentication failed") {
		t.Fatalf("partial does not show the tenant's backup job: %s", body)
	}
	if strings.Contains(body, "other-box") {
		t.Fatalf("partial leaked another tenant's job: %s", body)
	}
	if !strings.Contains(body, `hx-get="/backups/jobs"`) {
		t.Fatal("job card must keep polling for live progress")
	}
}

func TestBackupJobsClearKeepsActiveAndOtherTenants(t *testing.T) {
	s := newTestServer(t)
	alice, err := s.App.DB.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.App.DB.CreateUser("bob", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range []models.Job{
		{ID: "a1b2c3d4e5f6000000000000", Kind: "restic.backup", Target: "alice-box", OwnerID: alice.ID, Status: "failed"},
		{ID: "a1b2c3d4e5f6000000000001", Kind: "restic.check", Target: "alice-box", OwnerID: alice.ID, Status: "running"},
		{ID: "a1b2c3d4e5f6000000000002", Kind: "restic.backup", Target: "bob-box", OwnerID: bob.ID, Status: "done"},
	} {
		if err := s.App.DB.CreateJob(&j); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	s.handleBackupJobsClear(rec, tenantRequest(http.MethodPost, "/backups/jobs/clear", alice))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	remaining, err := s.App.DB.ListBackupJobsScoped(models.Scope{Admin: true}, 25)
	if err != nil || len(remaining) != 2 {
		t.Fatalf("remaining = %+v, %v; want 2", remaining, err)
	}
	for _, j := range remaining {
		if j.ID == "a1b2c3d4e5f6000000000000" {
			t.Fatal("finished job was not cleared")
		}
	}
}
