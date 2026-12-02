package instances

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/models"
)

func TestUniqueVolumeNamePreventsCollisions(t *testing.T) {
	a, err := uniqueVolumeName("web", "db-data")
	if err != nil {
		t.Fatal(err)
	}
	b, err := uniqueVolumeName("web-db", "data")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("expected distinct volume names, both got %q", a)
	}
	if !strings.HasPrefix(a, "web-") {
		t.Errorf("volume name %q missing instance prefix", a)
	}
	if !strings.HasPrefix(b, "web-db-") {
		t.Errorf("volume name %q missing instance prefix", b)
	}

	// Long instance + volume names must stay within Incus's 63-char limit.
	longInst := strings.Repeat("a", 50)
	longVol := strings.Repeat("b", 30)
	got, err := uniqueVolumeName(longInst, longVol)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 63 {
		t.Fatalf("volume name length = %d (%q), want <= 63", len(got), got)
	}
	if !strings.HasPrefix(got, longInst+"-") {
		t.Errorf("long volume name %q lost instance prefix", got)
	}
}

func TestRenameInstanceAtomicPreservesDomainIDs(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "console.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	u, err := db.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveInstanceMeta(&models.InstanceMeta{Name: "old-vm", OwnerID: u.ID, Kind: "container"}); err != nil {
		t.Fatal(err)
	}
	dom, err := db.CreateDomain("old-vm", "app.example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	domID := dom.ID
	if err := db.SaveSnapshotMeta(&models.SnapshotMeta{InstanceName: "old-vm", Name: "snap1"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveBackup(&models.Backup{InstanceName: "old-vm", Name: "bak1", Status: "complete"}); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertMetric(&models.Metric{InstanceName: "old-vm", TS: time.Now(), CPUPct: 12.5}); err != nil {
		t.Fatal(err)
	}

	if err := db.RenameInstance("old-vm", "new-vm"); err != nil {
		t.Fatalf("RenameInstance: %v", err)
	}

	if _, err := db.GetInstanceMeta("old-vm"); err == nil {
		t.Fatal("old-vm metadata still exists after rename")
	}
	meta, err := db.GetInstanceMeta("new-vm")
	if err != nil || meta.OwnerID != u.ID {
		t.Fatalf("new-vm metadata = %+v, err = %v", meta, err)
	}
	doms, err := db.ListDomainsForInstance("new-vm")
	if err != nil || len(doms) != 1 || doms[0].ID != domID {
		t.Fatalf("domains after rename = %+v (want preserved ID %d), err = %v", doms, domID, err)
	}
	snaps, err := db.ListSnapshotMetaForInstance("new-vm")
	if err != nil || len(snaps) != 1 {
		t.Fatalf("snapshots after rename = %+v, err = %v", snaps, err)
	}
	baks, err := db.ListBackupsForInstance("new-vm")
	if err != nil || len(baks) != 1 {
		t.Fatalf("backups after rename = %+v, err = %v", baks, err)
	}
	if latest, err := db.LatestMetric("new-vm"); err != nil || latest == nil {
		t.Fatalf("latest metric after rename = %+v, err = %v", latest, err)
	}
}
func TestScopedInstanceAuxiliaryQueries(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "console.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	alice, err := db.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := db.CreateUser("bob", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []models.InstanceMeta{
		{Name: "alice-vm", OwnerID: alice.ID, Kind: "container"},
		{Name: "bob-vm", OwnerID: bob.ID, Kind: "container"},
	} {
		if err := db.SaveInstanceMeta(&m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.CreateDomain("alice-vm", "a.example.com", 80); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateDomain("bob-vm", "b.example.com", 80); err != nil {
		t.Fatal(err)
	}
	ipA, err := db.CreateDedicatedIP("198.51.100.1", "10.0.0.1", "incusbr0", "a")
	if err != nil {
		t.Fatal(err)
	}
	ipB, err := db.CreateDedicatedIP("198.51.100.2", "10.0.0.2", "incusbr0", "b")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignDedicatedIP(ipA.ID, "alice-vm", "10.1.0.2", false); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignDedicatedIP(ipB.ID, "bob-vm", "10.1.0.3", false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := db.InsertMetric(&models.Metric{InstanceName: "alice-vm", TS: now, CPUPct: 11}); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertMetric(&models.Metric{InstanceName: "bob-vm", TS: now, CPUPct: 22}); err != nil {
		t.Fatal(err)
	}

	aliceScope := models.Scope{UserID: alice.ID}
	doms, err := db.ListDomainsByInstanceScoped(aliceScope)
	if err != nil || len(doms) != 1 || len(doms["alice-vm"]) != 1 {
		t.Fatalf("alice scoped domains = %+v, err = %v", doms, err)
	}
	dips, err := db.ListDedicatedIPsByInstanceScoped(aliceScope)
	if err != nil || len(dips) != 1 || len(dips["alice-vm"]) != 1 {
		t.Fatalf("alice scoped dedicated IPs = %+v, err = %v", dips, err)
	}
	mets, err := db.LatestMetricsMapScoped(aliceScope)
	if err != nil || len(mets) != 1 || mets["alice-vm"].CPUPct != 11 {
		t.Fatalf("alice scoped metrics = %+v, err = %v", mets, err)
	}

	// Admin scope sees both tenants.
	adminScope := models.Scope{Admin: true}
	if allDoms, err := db.ListDomainsByInstanceScoped(adminScope); err != nil || len(allDoms) != 2 {
		t.Fatalf("admin domains = %+v, err = %v", allDoms, err)
	}
	if allDIPs, err := db.ListDedicatedIPsByInstanceScoped(adminScope); err != nil || len(allDIPs) != 2 {
		t.Fatalf("admin dedicated IPs = %+v, err = %v", allDIPs, err)
	}
	if allMets, err := db.LatestMetricsMapScoped(adminScope); err != nil || len(allMets) != 2 {
		t.Fatalf("admin metrics = %+v, err = %v", allMets, err)
	}
}
