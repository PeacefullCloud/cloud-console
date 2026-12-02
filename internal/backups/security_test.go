package backups

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/config"
	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/models"
)

func TestValidateDestinationSSRFForSFTPAndDNS(t *testing.T) {
	origLookup := lookupIPAddr
	defer func() { lookupIPAddr = origLookup }()

	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind-loopback.example":
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "rebind-private.example":
			return []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}, nil
		case "rebind-imds.example":
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		case "public-backup.example":
			return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
		default:
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
	}

	rejectCases := []struct {
		name    string
		dest    models.BackupDestination
		isAdmin bool
	}{
		{"sftp loopback ip", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@127.0.0.1/bak"}, true},
		{"sftp imds ip", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@169.254.169.254/bak"}, true},
		{"sftp localhost", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@localhost/bak"}, true},
		{"sftp non-admin private ip", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@10.0.0.5/bak"}, false},
		{"sftp dns loopback", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@rebind-loopback.example/bak"}, true},
		{"sftp dns imds", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@rebind-imds.example/bak"}, true},
		{"sftp dns non-admin private", models.BackupDestination{Name: "a", Kind: "sftp", RepoURL: "sftp:u@rebind-private.example/bak"}, false},
		{"s3 dns loopback", models.BackupDestination{Name: "a", Kind: "s3", RepoURL: "s3:https://rebind-loopback.example/bucket"}, true},
		{"s3 dns non-admin private", models.BackupDestination{Name: "a", Kind: "s3", RepoURL: "s3:https://rebind-private.example/bucket"}, false},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateDestination(&tc.dest, tc.isAdmin); err == nil {
				t.Fatalf("ValidateDestination(%s) = nil, want rejection", tc.name)
			}
		})
	}

	// Public resolved IP and admin-configured private IP should pass.
	if err := ValidateDestination(&models.BackupDestination{
		Name: "ok-public", Kind: "sftp", RepoURL: "sftp:u@public-backup.example/bak",
	}, false); err != nil {
		t.Fatalf("public sftp destination rejected: %v", err)
	}
	if err := ValidateDestination(&models.BackupDestination{
		Name: "ok-admin-priv", Kind: "sftp", RepoURL: "sftp:u@rebind-private.example/bak",
	}, true); err != nil {
		t.Fatalf("admin private sftp destination rejected: %v", err)
	}
}

func TestSFTPHostKeyPinningAndTOFU(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := database.Open(filepath.Join(dir, "console.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	u, err := db.CreateUser("alice", "pw", auth.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	destID, err := db.CreateBackupDestination(&models.BackupDestination{
		UserID:       u.ID,
		Name:         "box",
		Kind:         "sftp",
		RepoURL:      "sftp:u1@box.example.com:23/backups",
		RepoPassword: "pw",
		SFTPPassword: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	dest, err := db.GetBackupDestination(destID)
	if err != nil {
		t.Fatal(err)
	}

	opts, _, khPath, cleanup, err := prepareSFTPOptsPinned(dest, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	joined := strings.Join(opts, " ")
	if strings.Contains(joined, "/dev/null") {
		t.Fatalf("sftp.command must never discard host keys to /dev/null: %s", joined)
	}
	if !strings.Contains(joined, "UserKnownHostsFile="+khPath) {
		t.Fatalf("expected temp known_hosts path in opts: %s", joined)
	}
	if !strings.Contains(joined, "Hostname=203.0.113.10") || !strings.Contains(joined, "HostKeyAlias=box.example.com") {
		t.Fatalf("expected DNS-rebinding IP pin in opts: %s", joined)
	}
	if !strings.HasSuffix(joined, "-s -- u1@box.example.com sftp") {
		t.Fatalf("expected -s before -- and user@host so ssh invokes sftp subsystem: %s", joined)
	}

	// Simulate ssh recording a host key on first connection and verify TOFU persistence.
	if err := os.WriteFile(khPath, []byte("box.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := New(&core.App{Cfg: &config.Config{DataDir: dir}, DB: db, Log: log})
	svc.persistLearnedKnownHosts(dest, khPath)

	reloaded, err := db.GetBackupDestination(destID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reloaded.SSHKnownHosts, "AAAAC3NzaC1lZDI1NTE5AAAAITEST") {
		t.Fatalf("learned host key not persisted: %q", reloaded.SSHKnownHosts)
	}

	// Next run must enforce StrictHostKeyChecking=yes.
	opts2, _, _, cleanup2, err := prepareSFTPOptsPinned(reloaded, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	if !strings.Contains(strings.Join(opts2, " "), "StrictHostKeyChecking=yes") {
		t.Fatalf("expected strict host key checking after TOFU pin: %v", opts2)
	}
}

func TestListActiveJobsWithPayloadByKinds(t *testing.T) {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := database.Open(filepath.Join(t.TempDir(), "console.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.CreateJob(&models.Job{
		ID: "j-bak", Kind: JobCreate, Target: "vm1", Payload: `{"instance":"vm1","name":"b1"}`, Status: "running",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateJob(&models.Job{
		ID: "j-other", Kind: "instance.create", Target: "vm2", Payload: `{"secret":"x"}`, Status: "queued",
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListActiveJobsWithPayloadByKinds(JobCreate, JobExport, JobRestore)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != "j-bak" || !strings.Contains(rows[0].Payload, `"b1"`) {
		t.Fatalf("unexpected active backup jobs: %+v", rows)
	}
}
func TestS3ValidatingProxyBlocksDNSRebinding(t *testing.T) {
	origLookup := lookupIPAddr
	defer func() { lookupIPAddr = origLookup }()

	lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind-loopback.example":
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "rebind-imds.example":
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		case "rebind-lan.example":
			return []net.IPAddr{{IP: net.ParseIP("10.0.0.9")}}, nil
		default:
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
	}

	proxyAddr, cleanup, err := startS3ValidatingProxy(false)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	proxyURL, err := url.Parse(proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// Plain HTTP to DNS-rebound loopback/IMDS/private must be rejected with 403.
	for _, target := range []string{
		"http://rebind-loopback.example:8080/bucket",
		"http://rebind-imds.example/latest/meta-data/",
		"http://rebind-lan.example:9000/bucket",
	} {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("proxy HTTP request to %s errored unexpectedly: %v", target, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("proxy HTTP %s status = %d, want 403", target, resp.StatusCode)
		}
	}

	// HTTPS CONNECT tunnel to DNS-rebound loopback must also be rejected.
	if resp, err := client.Get("https://rebind-loopback.example:443/bucket"); err == nil {
		resp.Body.Close()
		t.Fatalf("proxy HTTPS CONNECT to loopback succeeded with status %d, want error", resp.StatusCode)
	}

	// prepareResticTransport for S3 must inject HTTP_PROXY/HTTPS_PROXY and clear NO_PROXY.
	_, env, _, pCleanup, err := prepareResticTransport(&models.BackupDestination{Kind: "s3"}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer pCleanup()
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "HTTPS_PROXY=http://127.0.0.1:") || !strings.Contains(joined, "NO_PROXY=") {
		t.Fatalf("prepareResticTransport S3 env missing proxy settings: %v", env)
	}
}
func TestMapResticErrorCompatWithRestic016(t *testing.T) {
	baseErr := errors.New("exit status 1")
	noRepoStderr := "subprocess ssh: Warning: Permanently added 'box.example.com' (ED25519) to the list of known hosts.\nFatal: unable to open config file: Lstat: file does not exist\nIs there a repository at the following location?\nsftp://u@box.example.com:23/bak/__verify__"
	if got := mapResticError(baseErr, noRepoStderr); !errors.Is(got, errResticNoRepo) {
		t.Fatalf("mapResticError(no repo) = %v, want errResticNoRepo", got)
	}
	if got := mapResticError(baseErr, "Fatal: wrong password or no key found"); !strings.Contains(got.Error(), "incorrect restic repository password") {
		t.Fatalf("mapResticError(bad pass) = %v", got)
	}
	if got := mapResticError(baseErr, "Fatal: unable to create lock in backend: repository is already locked exclusively"); !errors.Is(got, errResticLocked) {
		t.Fatalf("mapResticError(locked) = %v, want errResticLocked", got)
	}
}

func TestResticAutoUnlocksStaleLock(t *testing.T) {
	dir := t.TempDir()
	lockFlag := filepath.Join(dir, "locked")
	if err := os.WriteFile(lockFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeRestic := filepath.Join(dir, "fake-restic")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "unlock" ]; then
    rm -f "` + lockFlag + `"
    exit 0
  fi
done
if [ -f "` + lockFlag + `" ]; then
  echo "unable to create lock in backend: repository is already locked by PID 9999" >&2
  exit 11
fi
echo "[]"
exit 0
`
	if err := os.WriteFile(fakeRestic, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := database.Open(filepath.Join(dir, "test.db"), log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	admin, err := db.CreateUser("admin", "pw", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	app := &core.App{
		Cfg: &config.Config{DataDir: dir},
		DB:  db,
		Log: log,
	}
	svc := New(app)
	svc.SetResticBinary(fakeRestic)

	dest := &models.BackupDestination{
		ID:           1,
		UserID:       admin.ID,
		Name:         "LocalTest",
		Kind:         "local",
		RepoURL:      filepath.Join(dir, "repo"),
		RepoPassword: "secret",
	}
	out, err := svc.runRestic(context.Background(), dest, "vm1", "forget", "abc12345", "--prune", "--json")
	if err != nil {
		t.Fatalf("expected stale lock to auto-unlock and retry cleanly, got err=%v", err)
	}
	if strings.TrimSpace(string(out)) != "[]" {
		t.Errorf("unexpected output = %q", string(out))
	}
}
