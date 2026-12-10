package instances

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/database"
)

func TestDefaultLaunchScriptPersistenceAndScope(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"), log)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	svc := New(&core.App{DB: db, Log: log})

	initial := svc.GetDefaultLaunchScript()
	if initial.Enabled || initial.Scope != LaunchScopeAll || initial.Script != "" {
		t.Fatalf("unexpected default config: %+v", initial)
	}
	if initial.AppliesTo(KindContainer) || initial.AppliesTo(KindVM) {
		t.Fatal("disabled default script should not apply")
	}

	want := DefaultLaunchScript{
		Enabled:      true,
		Scope:        LaunchScopeVM,
		RunOnRebuild: true,
		Script:       "#!/bin/sh\r\necho hello\r\n",
	}
	if err := svc.SaveDefaultLaunchScript(want); err != nil {
		t.Fatalf("save: %v", err)
	}

	got := svc.GetDefaultLaunchScript()
	if !got.Enabled || got.Scope != LaunchScopeVM || !got.RunOnRebuild || got.Script != "#!/bin/sh\necho hello" {
		t.Fatalf("unexpected loaded config: %+v", got)
	}
	if !got.AppliesTo(KindVM) {
		t.Error("expected script to apply to VMs")
	}
	if got.AppliesTo(KindContainer) {
		t.Error("expected VM-only script not to apply to containers")
	}

	if err := svc.SaveDefaultLaunchScript(DefaultLaunchScript{Scope: "bogus"}); err == nil {
		t.Error("expected invalid scope error")
	}
	if err := svc.SaveDefaultLaunchScript(DefaultLaunchScript{Script: "bad\x00script"}); err == nil {
		t.Error("expected null byte error")
	}
	if err := svc.SaveDefaultLaunchScript(DefaultLaunchScript{Script: strings.Repeat("a", maxLaunchScriptBytes+1)}); err == nil {
		t.Error("expected oversized script error")
	}
}

func TestPickCloudInitUserData(t *testing.T) {
	if got := pickCloudInitUserData("#cloud-config\npackages: [curl]", "echo hi"); !strings.HasPrefix(got, "#cloud-config") {
		t.Fatalf("expected default #cloud-config to win over shell script, got %q", got)
	}
	if got := pickCloudInitUserData("#cloud-config\na: 1", "#cloud-config\nb: 2"); got != "#cloud-config\nb: 2" {
		t.Fatalf("expected custom #cloud-config to win over default #cloud-config, got %q", got)
	}
}
