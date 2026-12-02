package web

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/jobs"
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
func TestActiveJobTrackerExcludesBackupJobs(t *testing.T) {
	s := newTestServer(t)
	s.Renderer = newTestRenderer(t)
	alice, err := s.App.DB.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range []models.Job{
		{ID: "bak-1", Kind: "restic.backup", Target: "vm1", Status: "running", Progress: 50, OwnerID: alice.ID},
		{ID: "bak-2", Kind: "backup.create", Target: "vm2", Status: "queued", OwnerID: alice.ID},
		{ID: "create-1", Kind: "instance.create", Target: "vm3", Status: "running", Progress: 20, OwnerID: alice.ID},
	} {
		if err := s.App.DB.CreateJob(&j); err != nil {
			t.Fatal(err)
		}
	}

	// /jobs/active (used by /instances) must NOT show backup or restic jobs.
	rec := httptest.NewRecorder()
	s.handleActiveJobs(rec, tenantRequest(http.MethodGet, "/jobs/active", alice))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "vm1") || strings.Contains(body, "vm2") {
		t.Fatalf("/jobs/active should exclude backup jobs, got: %s", body)
	}
	if !strings.Contains(body, "vm3") {
		t.Fatalf("/jobs/active should still include non-backup instance jobs, got: %s", body)
	}

	// Per-instance backup jobs endpoint must show ONLY vm1's backup progress.
	rec2 := httptest.NewRecorder()
	req2 := tenantRequest(http.MethodGet, "/instances/vm1/backups/jobs", alice)
	req2.SetPathValue("name", "vm1")
	s.handleInstanceBackupJobs(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("instance backup jobs status = %d, want 200", rec2.Code)
	}
	body2 := rec2.Body.String()
	if !strings.Contains(body2, "bak-1") || !strings.Contains(body2, "width: 50%") {
		t.Fatalf("instance backup jobs missing live progress for vm1: %s", body2)
	}
	if strings.Contains(body2, "bak-2") || strings.Contains(body2, "vm2") {
		t.Fatalf("instance backup jobs leaked another instance's job: %s", body2)
	}
	if !strings.Contains(body2, `hx-get="/instances/vm1/backups/jobs"`) {
		t.Fatalf("instance backup jobs missing polling attribute: %s", body2)
	}
}

func TestTabBackupsShowsProgressAndOffsiteButtonLabel(t *testing.T) {
	renderer := newTestRenderer(t)
	data := instanceData{
		baseData: baseData{
			CSRF: "tok",
			User: &models.User{ID: 1, Username: "alice", Role: auth.RoleOperator},
		},
		Inst: &instances.Instance{Name: "web-1"},
		BackupJobs: []models.Job{
			{ID: "job-99", Kind: "restic.backup", Target: "web-1", Status: "running", Progress: 64, Message: "Streaming (64%)"},
		},
		BackupJobsActive: true,
		ResticDestinations: []models.BackupDestination{
			{ID: 1, Name: "HetznerBox", Kind: "sftp"},
		},
	}
	var buf bytes.Buffer
	if err := renderer.ExecutePartial(&buf, "instance", "tab_backups", data); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Start Offsite Backup") {
		t.Error("tab_backups button was not renamed to 'Start Offsite Backup'")
	}
	if strings.Contains(out, "Backup to Restic") {
		t.Error("tab_backups still contains old 'Backup to Restic' label")
	}
	if !strings.Contains(out, "Streaming (64%)") || !strings.Contains(out, "width: 64%") {
		t.Error("tab_backups did not render per-instance backup progress")
	}
}
func TestBackupsPageTabsAndFiltersRender(t *testing.T) {
	renderer := newTestRenderer(t)
	for _, tab := range []string{"backups", "jobs", "destinations"} {
		data := backupsData{
			baseData: baseData{
				Title: "Backups",
				Nav:   "backups",
				CSRF:  "tok",
				User:  &models.User{ID: 1, Username: "alice", Role: auth.RoleOperator},
			},
			Tab:                tab,
			TotalBackups:       1,
			ActiveJobCount:     1,
			BackupJobsActive:   true,
			FilterInstances:    []string{"vm-alpha"},
			FilterDestinations: []string{"HetznerBox"},
			ResticDestinations: []models.BackupDestination{
				{ID: 1, Name: "HetznerBox", Kind: "sftp", RepoURL: "sftp://u@box:23/bak", LastCheckStatus: "ok (empty repository)"},
			},
			ResticSnapshots: []models.ResticSnapshot{
				{ID: 1, InstanceName: "vm-alpha", SnapshotID: "abcdef12", DestinationName: "HetznerBox", DestinationKind: "sftp"},
			},
			BackupJobs: []models.Job{
				{ID: "job-1", Kind: "restic.backup", Target: "vm-alpha", Status: "running", Progress: 40},
			},
		}
		rec := httptest.NewRecorder()
		if err := renderer.Render(rec, http.StatusOK, "backups", data); err != nil {
			t.Fatalf("render backups tab=%s: %v", tab, err)
		}
		body := rec.Body.String()
		for _, want := range []string{
			`data-backups-tab="backups"`,
			`data-backups-tab="jobs"`,
			`data-backups-tab="destinations"`,
			`id="backups-search"`,
			`id="backup-jobs-search"`,
			`data-job-status-filter="failed"`,
			`id="add-destination-modal"`,
			`id="destination-form"`,
			`data-sftp-auth="key"`,
			`data-sftp-auth="password"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("tab=%s missing %q", tab, want)
			}
		}
		activeMarker := `data-backups-panel="` + tab + `"`
		if !strings.Contains(body, activeMarker) {
			t.Errorf("tab=%s missing panel %q", tab, activeMarker)
		}
	}
}

func TestBackupDeletesEnqueueAsyncJobs(t *testing.T) {
	s := newTestServer(t)
	s.App.Cfg.DataDir = t.TempDir()
	s.App.Jobs = jobs.New(s.App.DB, s.App.Log, 1)
	s.Backups = backups.New(s.App)
	s.Backups.RegisterJobHandlers()
	alice, err := s.App.DB.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.App.DB.SaveInstanceMeta(&models.InstanceMeta{Name: "web-1", OwnerID: alice.ID}); err != nil {
		t.Fatal(err)
	}
	destID, err := s.App.DB.CreateBackupDestination(&models.BackupDestination{
		UserID:       alice.ID,
		Name:         "HetznerBox",
		Kind:         "sftp",
		RepoURL:      "sftp://u@box:23/bak",
		RepoPassword: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	snapID, err := s.App.DB.SaveResticSnapshot(&models.ResticSnapshot{
		DestinationID:  destID,
		InstanceName:   "web-1",
		SnapshotID:     "deadbeef1234",
		BackupName:     "nightly",
		SizeBytes:      1024,
		DataAddedBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Off-site snapshot delete must enqueue a restic.delete job and redirect immediately.
	form := "next=%2Fbackups%3Ftab%3Djobs"
	req := tenantRequest(http.MethodPost, "/instances/web-1/restic/1/delete", alice)
	req.Body = io.NopCloser(strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("name", "web-1")
	req.SetPathValue("id", strconv.FormatInt(snapID, 10))
	rec := httptest.NewRecorder()
	s.handleResticSnapshotDelete(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("restic delete status = %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/backups?tab=jobs" {
		t.Errorf("restic delete redirect = %q, want /backups?tab=jobs", loc)
	}
	jobsList, err := s.App.DB.ListBackupJobsScoped(models.Scope{UserID: alice.ID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundRestic := false
	for _, j := range jobsList {
		if j.Kind == "restic.delete" && j.Target == "web-1" && j.Status == "queued" {
			foundRestic = true
		}
	}
	if !foundRestic {
		t.Fatalf("expected queued restic.delete job, got %+v", jobsList)
	}

	// Duplicate delete while already queued should be rejected without enqueueing a second job.
	req2 := tenantRequest(http.MethodPost, "/instances/web-1/restic/1/delete", alice)
	req2.SetPathValue("name", "web-1")
	req2.SetPathValue("id", strconv.FormatInt(snapID, 10))
	rec2 := httptest.NewRecorder()
	s.handleResticSnapshotDelete(rec2, req2)
	jobsAfterDup, _ := s.App.DB.ListBackupJobsScoped(models.Scope{UserID: alice.ID}, 10)
	if len(jobsAfterDup) != len(jobsList) {
		t.Errorf("duplicate restic delete enqueued extra job: before=%d after=%d", len(jobsList), len(jobsAfterDup))
	}

	// 2. Local archive delete must enqueue a backup.delete job and redirect immediately.
	reqLocal := tenantRequest(http.MethodPost, "/instances/web-1/backups/snap-1/delete", alice)
	reqLocal.Body = io.NopCloser(strings.NewReader(form))
	reqLocal.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLocal.SetPathValue("name", "web-1")
	reqLocal.SetPathValue("backup", "snap-1")
	recLocal := httptest.NewRecorder()
	s.handleBackupDelete(recLocal, reqLocal)
	if recLocal.Code != http.StatusSeeOther {
		t.Fatalf("local delete status = %d, want 303", recLocal.Code)
	}
	if loc := recLocal.Header().Get("Location"); loc != "/backups?tab=jobs" {
		t.Errorf("local delete redirect = %q, want /backups?tab=jobs", loc)
	}
	jobsList, _ = s.App.DB.ListBackupJobsScoped(models.Scope{UserID: alice.ID}, 10)
	foundLocal := false
	for _, j := range jobsList {
		if j.Kind == "backup.delete" && j.Target == "web-1" && j.Status == "queued" {
			foundLocal = true
		}
	}
	if !foundLocal {
		t.Fatalf("expected queued backup.delete job, got %+v", jobsList)
	}
	if got := jobTitle("backup.delete"); got != "Delete backup" {
		t.Errorf("jobTitle(backup.delete) = %q", got)
	}
	if got := jobTitle("restic.delete"); got != "Delete off-site backup" {
		t.Errorf("jobTitle(restic.delete) = %q", got)
	}
}
