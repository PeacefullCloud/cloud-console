package database

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/peaceful/cloud-console/internal/models"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "console.db"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newJob(t *testing.T, db *DB, id string) {
	t.Helper()
	err := db.CreateJob(&models.Job{ID: id, Kind: "instance.create", Target: "web", Payload: `{"root_password":"hunter2"}`, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
}

func payloadOf(t *testing.T, db *DB, id string) string {
	t.Helper()
	p, err := db.JobPayload(id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJobPayloadSurvivesWhileActive(t *testing.T) {
	db := openTestDB(t)
	newJob(t, db, "a")
	if err := db.StartJob("a"); err != nil {
		t.Fatal(err)
	}
	if payloadOf(t, db, "a") == "" {
		t.Fatal("a running job still needs its payload")
	}
}

func TestFinishJobWipesPayload(t *testing.T) {
	for _, status := range []string{"done", "failed"} {
		db := openTestDB(t)
		newJob(t, db, "a")
		if err := db.FinishJob("a", status, "x", ""); err != nil {
			t.Fatal(err)
		}
		if got := payloadOf(t, db, "a"); got != "" {
			t.Errorf("%s job kept its payload: %q", status, got)
		}
	}
}

func TestFailStaleJobsOnlyFailsRunningOnes(t *testing.T) {
	db := openTestDB(t)
	newJob(t, db, "queued")
	newJob(t, db, "running")
	if err := db.StartJob("running"); err != nil {
		t.Fatal(err)
	}

	n, err := db.FailStaleJobs()
	if err != nil || n != 1 {
		t.Fatalf("FailStaleJobs = %d, %v; want 1", n, err)
	}
	if got := payloadOf(t, db, "running"); got != "" {
		t.Errorf("interrupted job kept its payload: %q", got)
	}

	// A job that never started can still run, so it keeps its payload.
	if got := payloadOf(t, db, "queued"); got == "" {
		t.Error("queued job lost its payload and can no longer run")
	}
	active, err := db.ListActiveJobs()
	if err != nil || len(active) != 1 || active[0].ID != "queued" {
		t.Errorf("active jobs after restart = %+v, %v", active, err)
	}
}

func TestWipeFinishedJobPayloads(t *testing.T) {
	db := openTestDB(t)
	newJob(t, db, "old")
	newJob(t, db, "live")
	// Simulate a row finished by an older build that left the payload behind.
	if _, err := db.sql.Exec(`UPDATE jobs SET status = 'done' WHERE id = 'old'`); err != nil {
		t.Fatal(err)
	}

	n, err := db.WipeFinishedJobPayloads()
	if err != nil || n != 1 {
		t.Fatalf("wiped %d, %v; want 1", n, err)
	}
	if payloadOf(t, db, "old") != "" {
		t.Error("finished job payload survived")
	}
	if payloadOf(t, db, "live") == "" {
		t.Error("a queued job's payload must be kept")
	}
}

func TestDeleteBackupJobsScoped(t *testing.T) {
	db := openTestDB(t)
	alice, _ := db.CreateUser("alice", "pw", "operator")
	bob, _ := db.CreateUser("bob", "pw", "operator")
	for _, j := range []models.Job{
		{ID: "a1b2c3d4e5f6000000000000", Kind: "restic.backup", OwnerID: alice.ID, Status: "failed"},
		{ID: "a1b2c3d4e5f6000000000001", Kind: "backup.create", OwnerID: alice.ID, Status: "done"},
		{ID: "a1b2c3d4e5f6000000000002", Kind: "restic.backup", OwnerID: alice.ID, Status: "running"},
		{ID: "a1b2c3d4e5f6000000000003", Kind: "restic.backup", OwnerID: bob.ID, Status: "done"},
	} {
		if err := db.CreateJob(&j); err != nil {
			t.Fatal(err)
		}
	}

	n, err := db.DeleteFinishedBackupJobsScoped(models.Scope{UserID: alice.ID})
	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v; want 2", n, err)
	}
	remaining, err := db.ListBackupJobsScoped(models.Scope{Admin: true}, 25)
	if err != nil || len(remaining) != 2 {
		t.Fatalf("remaining jobs = %+v, %v; want 2", remaining, err)
	}
	for _, j := range remaining {
		if j.ID != "a1b2c3d4e5f6000000000002" && j.ID != "a1b2c3d4e5f6000000000003" {
			t.Errorf("unexpected deleted job %q still present", j.ID)
		}
	}

	// One job can be removed individually, but only if it is finished.
	if err := db.CreateJob(&models.Job{
		ID: "a1b2c3d4e5f6000000000004", Kind: "restic.prune", OwnerID: alice.ID, Status: "done",
	}); err != nil {
		t.Fatal(err)
	}
	n, err = db.DeleteJobScoped(models.Scope{UserID: alice.ID}, "a1b2c3d4e5f6000000000004")
	if err != nil || n != 1 {
		t.Fatalf("single delete = %d, %v; want 1", n, err)
	}
}

func TestListBackupJobsScoped(t *testing.T) {
	db := openTestDB(t)
	alice, err := db.CreateUser("alice", "pw", "operator")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := db.CreateUser("bob", "pw", "operator")
	if err != nil {
		t.Fatal(err)
	}
	jobs := []models.Job{
		{ID: "local-done", Kind: "backup.create", OwnerID: alice.ID, Status: "done"},
		{ID: "restic-active", Kind: "restic.backup", OwnerID: alice.ID, Status: "running"},
		{ID: "check", Kind: "restic.check", OwnerID: alice.ID, Status: "failed"},
		{ID: "instances", Kind: "instance.create", OwnerID: alice.ID, Status: "queued"},
		{ID: "other-tenant", Kind: "restic.backup", OwnerID: bob.ID, Status: "done"},
	}
	for _, j := range jobs {
		if err := db.CreateJob(&j); err != nil {
			t.Fatal(err)
		}
	}

	scope := models.Scope{UserID: alice.ID}
	got, err := db.ListBackupJobsScoped(scope, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("backup jobs = %+v, want 3", got)
	}
	if got[0].ID != "restic-active" || got[0].Status != "running" {
		t.Fatalf("active job must come first, got %+v", got[0])
	}
	seen := map[string]bool{}
	for _, j := range got {
		seen[j.ID] = true
	}
	for _, id := range []string{"restic-active", "check", "local-done"} {
		if !seen[id] {
			t.Errorf("missing job %q in %+v", id, got)
		}
	}

	all, err := db.ListBackupJobsScoped(models.Scope{Admin: true}, 25)
	if err != nil || len(all) != 4 {
		t.Fatalf("admin backup jobs = %d, %v; want 4", len(all), err)
	}
}
