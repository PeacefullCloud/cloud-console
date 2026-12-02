package backups

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	incusapi "github.com/lxc/incus/v6/shared/api"

	"github.com/peaceful/cloud-console/internal/models"
)

// Restic exit codes that map to actionable UI errors.
const (
	resticExitPartial = 3
	resticExitNoRepo  = 10
	resticExitLocked  = 11
	resticExitBadPass = 12

	// verifyRepoProbe is the repository path used to check a destination that
	// has no snapshots yet. Repositories are per-instance, so there is nothing
	// real to check until the first backup creates one.
	verifyRepoProbe = "__verify__"
)

// errResticNoRepo lets callers distinguish "we reached the storage but the
// repository is empty" from a connectivity or authentication failure.
var (
	errResticNoRepo = errors.New("restic repository is not initialized")
	errResticLocked = errors.New("restic repository is locked by another operation")
)

type resticBackupPayload struct {
	DestinationID int64  `json:"destination_id"`
	Instance      string `json:"instance"`
	BackupName    string `json:"backup_name"`
}

type resticRestorePayload struct {
	SnapshotRowID  int64  `json:"snapshot_row_id"`
	DestinationID  int64  `json:"destination_id"`
	SourceInstance string `json:"source_instance"`
	TargetInstance string `json:"target_instance"`
	SnapshotID     string `json:"snapshot_id"`
	FailIfExists   bool   `json:"fail_if_exists,omitempty"`
}

type resticMaintenancePayload struct {
	DestinationID int64  `json:"destination_id"`
	Instance      string `json:"instance,omitempty"`
}

// RepoURLForInstance returns the per-instance repository prefix under a
// destination so prune locks on one VM never block backups on another.
//
// Restic is stricter about SFTP locations than our destination validator: the
// `sftp:user@host/path` form is accepted here but rejected by restic with
// "invalid format, hostname or path not found", and `sftp:user@host:23/path`
// silently treats "23" as part of the path instead of the port. Normalise SFTP
// destinations to restic's URL syntax before handing them over.
func RepoURLForInstance(dest *models.BackupDestination, instanceName string) string {
	if dest.Kind == "sftp" {
		if repo, err := resticSFTPRepo(dest.RepoURL, instanceName); err == nil {
			return repo
		}
	}
	base := strings.TrimRight(strings.TrimSpace(dest.RepoURL), "/")
	return base + "/" + instanceName
}

// resticSFTPRepo builds an SFTP repository URL in the form restic understands:
// sftp://user@host[:port]/path. A leading double slash keeps absolute remote
// paths absolute (restic strips the first slash from the URL path).
func resticSFTPRepo(repoURL, instanceName string) (string, error) {
	user, host, port, repoPath, absolute, err := parseSFTPRepoParts(repoURL)
	if err != nil {
		return "", err
	}
	if !safeSegment(instanceName) && instanceName != verifyRepoProbe {
		return "", ErrInvalidName
	}
	base := strings.Trim(repoPath, "/")
	if instanceName != "" {
		base = path.Join(base, instanceName)
	}
	if base == "" || base == "." {
		return "", errors.New("SFTP repository path is empty")
	}
	target := "/" + base
	if absolute {
		target = "/" + target
	}
	authority := user + "@" + host
	if port != "" {
		authority += ":" + port
	}
	return "sftp://" + authority + target, nil
}

func (s *Service) resticExecutable() string {
	if s.resticBin != "" {
		return s.resticBin
	}
	return "restic"
}

func (s *Service) resticCacheDir(destID int64, instanceName string) string {
	base := s.app.Cfg.DataDir
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "restic-cache", fmt.Sprintf("dest-%d-%s", destID, instanceName))
}

func (s *Service) buildResticEnv(dest *models.BackupDestination, instanceName string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"RESTIC_REPOSITORY=" + RepoURLForInstance(dest, instanceName),
		"RESTIC_PASSWORD=" + dest.RepoPassword,
	}
	if dest.Kind == "s3" {
		if dest.S3AccessKey != "" {
			env = append(env, "AWS_ACCESS_KEY_ID="+dest.S3AccessKey)
		}
		if dest.S3SecretKey != "" {
			env = append(env, "AWS_SECRET_ACCESS_KEY="+dest.S3SecretKey)
		}
		if dest.S3Region != "" {
			env = append(env, "AWS_DEFAULT_REGION="+dest.S3Region)
		}
	}
	return env
}

// lookupIPAddr resolves hostnames for SSRF validation and can be overridden in
// tests.
var lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

var cgnatNet = &net.IPNet{
	IP:   net.IPv4(100, 64, 0, 0),
	Mask: net.CIDRMask(10, 32),
}

func checkIPAllowed(ip net.IP, kind string, isAdmin bool) error {
	if ip == nil {
		return fmt.Errorf("%s repository IP address is invalid", kind)
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || cgnatNet.Contains(ip) {
		return fmt.Errorf("%s repository IP address is not allowed", kind)
	}
	if !isAdmin && ip.IsPrivate() {
		return fmt.Errorf("private %s endpoint addresses require administrator privileges", kind)
	}
	return nil
}

// validateRemoteHost enforces SSRF restrictions on both literal IPs and DNS
// hostnames. When DNS resolves, every returned IP is checked and the first
// validated IP is returned so callers (such as SFTP) can pin it against DNS
// rebinding.
func validateRemoteHost(ctx context.Context, host, kind string, isAdmin bool) (string, error) {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return "", fmt.Errorf("%s repository host is required", kind)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "metadata.google.internal" || h == "metadata" ||
		h == "ip6-localhost" || h == "ip6-loopback" {
		return "", fmt.Errorf("%s repository host is not allowed", kind)
	}
	if ip := net.ParseIP(h); ip != nil {
		if err := checkIPAllowed(ip, kind, isAdmin); err != nil {
			return "", err
		}
		return ip.String(), nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := lookupIPAddr(lookupCtx, h)
	if err != nil || len(addrs) == 0 {
		return "", nil
	}
	for _, a := range addrs {
		if err := checkIPAllowed(a.IP, kind, isAdmin); err != nil {
			return "", err
		}
	}
	return addrs[0].IP.String(), nil
}

// ValidateDestination checks a Restic backup destination for injection, path
// traversal, and SSRF before it is saved or executed.
func ValidateDestination(dest *models.BackupDestination, isAdmin bool) error {
	_, err := validateDestinationContext(context.Background(), dest, isAdmin)
	return err
}

func validateDestinationContext(ctx context.Context, dest *models.BackupDestination, isAdmin bool) (string, error) {
	if dest == nil {
		return "", errors.New("destination is required")
	}
	if strings.TrimSpace(dest.Name) == "" {
		return "", errors.New("destination name is required")
	}
	if strings.ContainsAny(dest.RepoURL, "\x00\r\n") {
		return "", errors.New("invalid characters in repository URL")
	}
	switch dest.Kind {
	case "sftp":
		_, host, _, _, _, err := parseSFTPRepoParts(dest.RepoURL)
		if err != nil {
			return "", err
		}
		if strings.ContainsAny(dest.SSHKnownHosts, "\x00\r") {
			return "", errors.New("invalid characters in SSH known_hosts")
		}
		return validateRemoteHost(ctx, host, "SFTP", isAdmin)
	case "s3":
		return validateS3Repo(ctx, dest.RepoURL, isAdmin)
	case "local":
		if !isAdmin {
			return "", errors.New("only administrators may configure local host-filesystem backup destinations")
		}
		return "", validateLocalRepo(dest.RepoURL)
	default:
		return "", errors.New("destination kind must be s3, sftp or local")
	}
}

func validateLocalRepo(repoURL string) error {
	raw := strings.TrimSpace(repoURL)
	if raw == "" || !filepath.IsAbs(raw) {
		return errors.New("local repository path must be an absolute path")
	}
	clean := filepath.Clean(raw)
	if clean != strings.TrimRight(raw, "/") && clean != raw {
		return errors.New("local repository path must not contain relative segments")
	}
	for _, forbidden := range []string{"/", "/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/proc", "/sys", "/dev", "/boot", "/root", "/run"} {
		if clean == forbidden || strings.HasPrefix(clean, forbidden+"/") {
			return fmt.Errorf("local repository path %q is in a restricted system directory", clean)
		}
	}
	return nil
}

func validateS3Repo(ctx context.Context, repoURL string, isAdmin bool) (string, error) {
	raw := strings.TrimSpace(repoURL)
	if !strings.HasPrefix(raw, "s3:") {
		return "", errors.New("S3 repository URL must start with s3:")
	}
	rest := strings.TrimPrefix(raw, "s3:")
	if rest == "" {
		return "", errors.New("S3 repository URL is missing endpoint and bucket")
	}
	parseTarget := rest
	if !strings.HasPrefix(parseTarget, "http://") && !strings.HasPrefix(parseTarget, "https://") {
		parseTarget = "https://" + parseTarget
	}
	u, err := url.Parse(parseTarget)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("invalid S3 repository URL")
	}
	if strings.Trim(u.Path, "/") == "" {
		return "", errors.New("S3 repository URL must include a bucket name")
	}
	return validateRemoteHost(ctx, u.Hostname(), "S3", isAdmin)
}

func validSSHIdentifier(s string, allowDots bool) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-':
		case allowDots && c == '.':
		default:
			return false
		}
	}
	return true
}

// parseSFTPRepo extracts user@host and port from a stored SFTP repository URL
// (e.g., "sftp:user@host:23/path" or "sftp://user@host:22/path").
func parseSFTPRepo(repoURL string) (userHost, port string, err error) {
	user, host, port, _, _, err := parseSFTPRepoParts(repoURL)
	if err != nil {
		return "", "", err
	}
	return user + "@" + host, port, nil
}

// parseSFTPRepoParts splits a stored SFTP URL into the pieces restic needs.
// Both the scp-like and URL forms are accepted on input; resticSFTPRepo turns
// either into the URL form before invoking restic. The absolute flag records
// whether the remote path starts at the filesystem root rather than the
// account's home directory.
func parseSFTPRepoParts(repoURL string) (user, host, port, repoPath string, absolute bool, err error) {
	raw := strings.TrimSpace(repoURL)
	fail := func(msg string) (string, string, string, string, bool, error) {
		return "", "", "", "", false, fmt.Errorf("%s", msg)
	}
	if strings.ContainsAny(raw, " \t\r\n'\"$`\\;&|<>\x00") {
		return fail("invalid characters in SFTP repository URL")
	}
	switch {
	case strings.HasPrefix(raw, "sftp://"):
		u, perr := url.Parse(raw)
		if perr != nil || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
			return fail("invalid SFTP repository URL")
		}
		user = u.User.Username()
		host = u.Hostname()
		port = u.Port()
		repoPath = u.Path
		// restic uses a double slash for absolute paths in the URL form.
		absolute = strings.HasPrefix(repoPath, "//")
	case strings.HasPrefix(raw, "sftp:"):
		rest := strings.TrimPrefix(raw, "sftp:")
		at := strings.IndexByte(rest, '@')
		if at <= 0 {
			return fail("SFTP repository URL must include user@host")
		}
		user = rest[:at]
		afterUser := rest[at+1:]

		// A slash after host[:port] is the form the console used to accept
		// (sftp:user@host:23/path). It is always relative to the home dir.
		// A colon without a slash is restic's scp-like host:path form; in
		// that form a leading slash means an absolute remote path.
		if slash := strings.IndexByte(afterUser, '/'); slash >= 0 {
			host = afterUser[:slash]
			repoPath = afterUser[slash:]
			if colon := strings.LastIndexByte(host, ':'); colon >= 0 {
				tail := host[colon+1:]
				// host: followed directly by the path means an absolute path,
				// not a port (restic's scp-like syntax).
				absolute = tail == ""
				if tail != "" {
					if _, perr := strconv.Atoi(tail); perr != nil {
						return fail("invalid SFTP port " + strconv.Quote(tail))
					}
					port = tail
				}
				host = host[:colon]
			}
		} else if colon := strings.IndexByte(afterUser, ':'); colon >= 0 {
			host = afterUser[:colon]
			repoPath = afterUser[colon+1:]
			absolute = strings.HasPrefix(repoPath, "/")
		} else {
			host = afterUser
		}
		if host == "" {
			return fail("SFTP repository URL is missing host")
		}
	default:
		return fail("not an SFTP repository URL")
	}

	if !validSSHIdentifier(user, true) {
		return fail("invalid SFTP username")
	}
	if strings.HasPrefix(host, "-") || (!validSSHIdentifier(host, true) && net.ParseIP(host) == nil) {
		return fail("invalid SFTP host")
	}
	if strings.Trim(repoPath, "/") == "" {
		return fail("SFTP repository URL must include a path")
	}
	if port != "" {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return fail(fmt.Sprintf("invalid SFTP port %q", port))
		}
	}
	return user, host, port, repoPath, absolute, nil
}

// prepareSFTPOpts prepares the isolated SSH environment for a restic SFTP
// repository and returns `-o sftp.command=...` plus any extra environment
// variables the spawned ssh needs. A destination authenticates either with a
// generated Ed25519 key or with a password (used by e.g. Hetzner Storage Box).
//
// Password auth uses OpenSSH's SSH_ASKPASS mechanism so no interactive TTY or
// external helper such as sshpass is required. The password lives only in a
// 0600 file inside a PrivateTmp-style temporary directory that is removed as
// soon as the restic command finishes.
func prepareSFTPOpts(dest *models.BackupDestination) ([]string, []string, func(), error) {
	opts, env, _, cleanup, err := prepareSFTPOptsPinned(dest, "")
	return opts, env, cleanup, err
}

func prepareSFTPOptsPinned(dest *models.BackupDestination, pinnedIP string) ([]string, []string, string, func(), error) {
	if dest.Kind != "sftp" {
		return nil, nil, "", func() {}, nil
	}
	user, host, port, _, _, err := parseSFTPRepoParts(dest.RepoURL)
	if err != nil {
		return nil, nil, "", nil, err
	}
	userHost := user + "@" + host

	tmpDir, err := os.MkdirTemp("", "cloud-console-restic-ssh-*")
	if err != nil {
		return nil, nil, "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	var args []string
	var extraEnv []string
	if password := dest.SFTPPassword; password != "" {
		passPath := filepath.Join(tmpDir, "password")
		if err := os.WriteFile(passPath, []byte(password), 0o600); err != nil {
			cleanup()
			return nil, nil, "", nil, err
		}
		askPath := filepath.Join(tmpDir, "askpass.sh")
		script := "#!/bin/sh\ncat " + strconv.Quote(passPath) + "\n"
		if err := os.WriteFile(askPath, []byte(script), 0o700); err != nil {
			cleanup()
			return nil, nil, "", nil, err
		}
		args = []string{
			"ssh",
			"-o", "BatchMode=no",
			// Restic's -o flag is a comma-separated slice: any comma here
			// would split sftp.command into two broken options and ssh
			// would exit with a usage error.
			"-o", "PreferredAuthentications=password",
			"-o", "PubkeyAuthentication=no",
			"-o", "NumberOfPasswordPrompts=1",
		}
		extraEnv = []string{
			"SSH_ASKPASS=" + askPath,
			"SSH_ASKPASS_REQUIRE=force",
			"DISPLAY=:0",
		}
	} else {
		if dest.SSHPrivateKey == "" {
			cleanup()
			return nil, nil, "", nil, errors.New("SFTP destination requires a password or an SSH private key")
		}
		keyPath := filepath.Join(tmpDir, "id_ed25519")
		if err := os.WriteFile(keyPath, []byte(dest.SSHPrivateKey), 0o600); err != nil {
			cleanup()
			return nil, nil, "", nil, err
		}
		args = []string{
			"ssh",
			"-i", keyPath,
			"-o", "BatchMode=yes",
			"-o", "IdentitiesOnly=yes",
		}
	}
	khPath := filepath.Join(tmpDir, "known_hosts")
	if strings.TrimSpace(dest.SSHKnownHosts) != "" {
		if err := os.WriteFile(khPath, []byte(dest.SSHKnownHosts+"\n"), 0o600); err != nil {
			cleanup()
			return nil, nil, "", nil, err
		}
		args = append(args, "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+khPath)
	} else {
		// Pin the host key into a temporary file on first connection (TOFU)
		// rather than discarding it to /dev/null; callers persist learned keys
		// to the destination row after a successful connection.
		if err := os.WriteFile(khPath, nil, 0o600); err != nil {
			cleanup()
			return nil, nil, "", nil, err
		}
		args = append(args, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+khPath)
	}
	if pinnedIP != "" && pinnedIP != host {
		args = append(args, "-o", "Hostname="+pinnedIP, "-o", "HostKeyAlias="+host)
	}
	if port != "" {
		args = append(args, "-p", port)
	}
	args = append(args, "-s", "--", userHost, "sftp")

	return []string{"-o", "sftp.command=" + strings.Join(args, " ")}, extraEnv, khPath, cleanup, nil
}

func mapResticError(err error, stderr string) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	code := -1
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	detail := strings.TrimSpace(stderr)
	// Restic 0.17+ uses distinct exit codes (10/11/12); restic 0.16 (e.g.
	// Ubuntu 24.04) exits 1 with canonical diagnostic strings on stderr.
	switch {
	case code == resticExitNoRepo || strings.Contains(detail, "Is there a repository at the following location?"):
		return errResticNoRepo
	case code == resticExitLocked || strings.Contains(detail, "repository is already locked"):
		return errResticLocked
	case code == resticExitBadPass || strings.Contains(detail, "wrong password or no key found"):
		return fmt.Errorf("incorrect restic repository password")
	case code == resticExitPartial:
		if detail != "" {
			return fmt.Errorf("restic partial read error: %s", detail)
		}
		return fmt.Errorf("restic partial read error")
	}
	if detail != "" {
		return fmt.Errorf("restic failed (exit %d): %s", code, detail)
	}
	return fmt.Errorf("restic failed: %w", err)
}

func (s *Service) destinationOwnerIsAdmin(dest *models.BackupDestination) bool {
	if s.app == nil || s.app.DB == nil || dest == nil || dest.UserID <= 0 {
		return false
	}
	u, err := s.app.DB.GetUser(dest.UserID)
	if err != nil || u == nil {
		return false
	}
	return u.Role == "admin"
}

func (s *Service) persistLearnedKnownHosts(dest *models.BackupDestination, khPath string) {
	if dest == nil || dest.Kind != "sftp" || strings.TrimSpace(dest.SSHKnownHosts) != "" || khPath == "" {
		return
	}
	data, err := os.ReadFile(khPath)
	if err != nil {
		return
	}
	learned := strings.TrimSpace(string(data))
	if learned == "" {
		return
	}
	dest.SSHKnownHosts = learned
	if s.app != nil && s.app.DB != nil && dest.ID > 0 {
		_ = s.app.DB.UpdateBackupDestinationKnownHosts(dest.ID, learned)
	}
}

func prepareResticTransport(dest *models.BackupDestination, isAdmin bool, pinnedIP string) (extraArgs []string, extraEnv []string, khPath string, cleanup func(), err error) {
	switch dest.Kind {
	case "sftp":
		return prepareSFTPOptsPinned(dest, pinnedIP)
	case "s3":
		proxyURL, proxyCleanup, pErr := startS3ValidatingProxy(isAdmin)
		if pErr != nil {
			return nil, nil, "", nil, pErr
		}
		env := []string{
			"HTTP_PROXY=" + proxyURL,
			"HTTPS_PROXY=" + proxyURL,
			"http_proxy=" + proxyURL,
			"https_proxy=" + proxyURL,
			"NO_PROXY=",
			"no_proxy=",
		}
		return nil, env, "", proxyCleanup, nil
	default:
		return nil, nil, "", func() {}, nil
	}
}

func (s *Service) runRestic(ctx context.Context, dest *models.BackupDestination, instanceName string, args ...string) ([]byte, error) {
	isAdmin := s.destinationOwnerIsAdmin(dest)
	pinnedIP, err := validateDestinationContext(ctx, dest, isAdmin)
	if err != nil {
		return nil, err
	}
	cacheDir := s.resticCacheDir(dest.ID, instanceName)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return nil, err
	}
	transportOpts, transportEnv, khPath, cleanup, err := prepareResticTransport(dest, isAdmin, pinnedIP)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	runOnce := func(cmdArgs []string) ([]byte, error) {
		fullArgs := append([]string{"--cache-dir", cacheDir}, transportOpts...)
		fullArgs = append(fullArgs, cmdArgs...)

		cmd := exec.CommandContext(ctx, s.resticExecutable(), fullArgs...)
		cmd.Env = append(s.buildResticEnv(dest, instanceName), transportEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			mapped := mapResticError(err, stderr.String())
			if errors.Is(mapped, errResticNoRepo) {
				// Repository is reachable over SSH even though uninitialized; pin host key.
				s.persistLearnedKnownHosts(dest, khPath)
			}
			return stdout.Bytes(), mapped
		}
		s.persistLearnedKnownHosts(dest, khPath)
		return stdout.Bytes(), nil
	}

	out, err := runOnce(args)
	if errors.Is(err, errResticLocked) && len(args) > 0 && args[0] != "unlock" {
		// A killed or restarted process can leave a stale lock in the repository.
		// `restic unlock` (without --remove-all) only removes stale locks whose
		// creator PID is dead or expired, preserving any live operation's lock.
		if s.app != nil && s.app.Log != nil {
			s.app.Log.Info("clearing stale restic lock and retrying", "dest", dest.Name, "instance", instanceName, "cmd", args[0])
		}
		if _, unlockErr := runOnce([]string{"unlock"}); unlockErr == nil {
			out, err = runOnce(args)
		}
	}
	return out, err
}

func (s *Service) ensureResticRepoInit(ctx context.Context, dest *models.BackupDestination, instanceName string) error {
	_, err := s.runRestic(ctx, dest, instanceName, "cat", "config")
	if err == nil {
		return nil
	}
	if errors.Is(err, errResticNoRepo) || strings.Contains(err.Error(), "not initialized") {
		if _, initErr := s.runRestic(ctx, dest, instanceName, "init"); initErr != nil {
			return fmt.Errorf("init repository: %w", initErr)
		}
		return nil
	}
	return err
}

// EnqueueResticBackup schedules a zero-temp-disk uncompressed Incus -> Restic
// streaming backup job.
func (s *Service) EnqueueResticBackup(username, instanceName string, destinationID int64, backupName string) (*models.Job, error) {
	if _, err := s.app.Incus.Instance(instanceName); err != nil {
		return nil, ErrNotFound
	}
	if _, err := s.app.DB.GetBackupDestination(destinationID); err != nil {
		return nil, fmt.Errorf("backup destination not found")
	}
	backupName = strings.TrimSpace(backupName)
	if backupName == "" {
		backupName = SuggestName(instanceName, time.Now())
	}
	if !validBackupName(backupName) {
		return nil, ErrInvalidName
	}
	payload, err := json.Marshal(resticBackupPayload{
		DestinationID: destinationID,
		Instance:      instanceName,
		BackupName:    backupName,
	})
	if err != nil {
		return nil, err
	}
	return s.app.Jobs.Enqueue(s.ownerOf(instanceName), username, JobResticBackup, instanceName, string(payload))
}

// EnqueueScheduledRestic enqueues an automatic Restic backup for instanceName
// when its owner has configured at least one Restic destination and no job is
// currently running for the instance.
func (s *Service) EnqueueScheduledRestic(instanceName string) {
	if s.app == nil || s.app.DB == nil || s.app.Jobs == nil {
		return
	}
	if jobs, err := s.app.DB.ListActiveJobs(); err == nil {
		for _, j := range jobs {
			if j.Target == instanceName {
				return
			}
		}
	}
	ownerID := s.ownerOf(instanceName)
	if ownerID <= 0 {
		return
	}
	dests, err := s.app.DB.ListBackupDestinationsScoped(models.Scope{UserID: ownerID})
	if err != nil || len(dests) == 0 {
		return
	}
	name := "auto-" + SuggestName(instanceName, time.Now())
	_, _ = s.EnqueueResticBackup("scheduler", instanceName, dests[0].ID, name)
}

func snapshotSourceInstance(snap *models.ResticSnapshot) string {
	if snap.RepoPrefix != "" {
		trimmed := strings.TrimRight(snap.RepoPrefix, "/")
		if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 && idx+1 < len(trimmed) {
			return trimmed[idx+1:]
		}
	}
	return snap.InstanceName
}

// checkRestoreQuota enforces host-wide and per-user instance quotas when a
// Restic restore will create a brand-new instance (i.e. targetInstance does not
// currently exist in Incus).
func (s *Service) checkRestoreQuota(ctx context.Context, ownerID int64, targetInstance string) error {
	if s.app == nil || s.app.Incus == nil {
		return nil
	}
	if _, err := s.app.Incus.Instance(targetInstance); err == nil {
		// Replacing an existing instance does not increase instance count.
		return nil
	}

	if limit := s.app.Cfg.MaxInstances; limit > 0 {
		existing, err := s.app.Incus.Instances(ctx)
		if err != nil {
			return fmt.Errorf("could not count existing instances: %w", err)
		}
		names := make(map[string]bool, len(existing))
		for i := range existing {
			names[existing[i].Name] = true
		}
		if activeJobs, err := s.app.DB.ListActiveJobs(); err == nil {
			for _, j := range activeJobs {
				if (j.Kind == "instance.create" || j.Kind == JobResticRestore || j.Kind == JobRestore) && j.Target != "" {
					names[j.Target] = true
				}
			}
		}
		if !names[targetInstance] && len(names) >= limit {
			return fmt.Errorf("%w: this console is limited to %d instances", ErrQuota, limit)
		}
	}

	if ownerID > 0 && s.app.DB != nil {
		user, err := s.app.DB.GetUser(ownerID)
		if err != nil {
			return fmt.Errorf("could not read the instance owner: %w", err)
		}
		if user.MaxInstances > 0 {
			used, err := s.app.DB.CountInstanceSlotsByOwner(ownerID, "instance.create")
			if err != nil {
				return fmt.Errorf("could not count the owner's instances: %w", err)
			}
			// Also count any in-flight restores for this owner whose target
			// does not already have a console metadata row.
			if activeJobs, err := s.app.DB.ListActiveJobs(); err == nil {
				seen := map[string]bool{}
				for _, j := range activeJobs {
					if (j.Kind == JobResticRestore || j.Kind == JobRestore) && j.OwnerID == ownerID && j.Target != "" && !seen[j.Target] {
						seen[j.Target] = true
						if _, merr := s.app.DB.GetInstanceMeta(j.Target); merr != nil {
							used++
						}
					}
				}
			}
			if used >= user.MaxInstances {
				return fmt.Errorf("%w: this account is limited to %d instances", ErrQuota, user.MaxInstances)
			}
		}
	}
	return nil
}

// EnqueueResticRestore schedules a streaming restore from Restic directly into
// Incus.
func (s *Service) EnqueueResticRestore(username string, snapshotRowID int64, targetInstance string) (*models.Job, error) {
	return s.EnqueueResticRestoreOpts(username, snapshotRowID, targetInstance, false)
}

// EnqueueResticRestoreOpts schedules a streaming restore from Restic directly
// into Incus. When failIfExists is true, the worker refuses to overwrite an
// existing instance with the same target name.
func (s *Service) EnqueueResticRestoreOpts(username string, snapshotRowID int64, targetInstance string, failIfExists bool) (*models.Job, error) {
	snap, err := s.app.DB.GetResticSnapshot(snapshotRowID)
	if err != nil {
		return nil, ErrNotFound
	}
	dest, err := s.app.DB.GetBackupDestination(snap.DestinationID)
	if err != nil {
		return nil, ErrNotFound
	}
	targetInstance = strings.TrimSpace(targetInstance)
	if targetInstance == "" {
		targetInstance = snap.InstanceName
	}
	sourceInstance := snapshotSourceInstance(snap)
	payload, err := json.Marshal(resticRestorePayload{
		SnapshotRowID:  snap.ID,
		DestinationID:  snap.DestinationID,
		SourceInstance: sourceInstance,
		TargetInstance: targetInstance,
		SnapshotID:     snap.SnapshotID,
		FailIfExists:   failIfExists,
	})
	if err != nil {
		return nil, err
	}

	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	ownerID := s.ownerOf(targetInstance)
	if ownerID == 0 {
		ownerID = dest.UserID
	}
	if err := s.checkRestoreQuota(context.Background(), ownerID, targetInstance); err != nil {
		return nil, err
	}
	return s.app.Jobs.Enqueue(ownerID, username, JobResticRestore, targetInstance, string(payload))
}

// EnqueueResticPrune schedules `restic forget --prune` using the destination's
// retention policy.
func (s *Service) EnqueueResticPrune(username string, destinationID int64, instanceName string) (*models.Job, error) {
	dest, err := s.app.DB.GetBackupDestination(destinationID)
	if err != nil {
		return nil, ErrNotFound
	}
	payload, err := json.Marshal(resticMaintenancePayload{
		DestinationID: destinationID,
		Instance:      instanceName,
	})
	if err != nil {
		return nil, err
	}
	target := "dest:" + dest.Name
	if instanceName != "" {
		target = instanceName
	}
	return s.app.Jobs.Enqueue(dest.UserID, username, JobResticPrune, target, string(payload))
}

// EnqueueResticCheck schedules `restic check --read-data-subset=5%` for a
// destination.
func (s *Service) EnqueueResticCheck(username string, destinationID int64) (*models.Job, error) {
	dest, err := s.app.DB.GetBackupDestination(destinationID)
	if err != nil {
		return nil, ErrNotFound
	}
	payload, err := json.Marshal(resticMaintenancePayload{
		DestinationID: destinationID,
	})
	if err != nil {
		return nil, err
	}
	return s.app.Jobs.Enqueue(dest.UserID, username, JobResticCheck, "dest:"+dest.Name, string(payload))
}

type resticDeletePayload struct {
	SnapshotRowID int64  `json:"snapshot_row_id"`
	DestinationID int64  `json:"destination_id"`
	SnapshotID    string `json:"snapshot_id"`
	Instance      string `json:"instance"`
}

// EnqueueResticDelete schedules `restic forget <id> --prune` on the background
// worker so slow remote prune operations never time out an HTTP request.
func (s *Service) EnqueueResticDelete(username string, snapshotRowID int64) (*models.Job, error) {
	snap, err := s.app.DB.GetResticSnapshot(snapshotRowID)
	if err != nil {
		return nil, ErrNotFound
	}
	dest, err := s.app.DB.GetBackupDestination(snap.DestinationID)
	if err != nil {
		return nil, ErrNotFound
	}
	if active, err := s.app.DB.ListActiveJobsWithPayloadByKinds(JobResticDelete); err == nil {
		for _, j := range active {
			var p resticDeletePayload
			if json.Unmarshal([]byte(j.Payload), &p) == nil && p.SnapshotRowID == snap.ID {
				return nil, fmt.Errorf("snapshot %s is already being deleted", snap.SnapshotID)
			}
		}
	}
	payload, err := json.Marshal(resticDeletePayload{
		SnapshotRowID: snap.ID,
		DestinationID: dest.ID,
		SnapshotID:    snap.SnapshotID,
		Instance:      snap.InstanceName,
	})
	if err != nil {
		return nil, err
	}
	ownerID := dest.UserID
	if ownerID == 0 {
		ownerID = s.ownerOf(snap.InstanceName)
	}
	return s.app.Jobs.Enqueue(ownerID, username, JobResticDelete, snap.InstanceName, string(payload))
}

func (s *Service) handleResticDelete(ctx context.Context, job *models.Job) error {
	var p resticDeletePayload
	if err := json.Unmarshal([]byte(job.Payload), &p); err != nil {
		return err
	}
	snap, err := s.app.DB.GetResticSnapshot(p.SnapshotRowID)
	if err != nil {
		// Already removed from the catalog.
		return nil
	}
	dest, err := s.app.DB.GetBackupDestination(snap.DestinationID)
	if err != nil {
		return err
	}
	s.app.Jobs.Progress(job.ID, 15, "Connecting to "+dest.Name)
	sourceInstance := snapshotSourceInstance(snap)
	s.app.Jobs.Progress(job.ID, 35, "Removing snapshot "+snap.SnapshotID+" and pruning "+dest.Name)
	if _, err := s.runRestic(ctx, dest, sourceInstance, "forget", snap.SnapshotID, "--prune", "--json"); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "no matching id found") {
			return err
		}
	}
	s.app.Jobs.Progress(job.ID, 90, "Updating backup catalog")
	return s.app.DB.DeleteResticSnapshot(snap.ID)
}

// DeleteResticSnapshot removes one snapshot from the Restic repo (`restic forget --prune`)
// and deletes its SQLite metadata row.
func (s *Service) DeleteResticSnapshot(ctx context.Context, snapshotRowID int64) error {
	snap, err := s.app.DB.GetResticSnapshot(snapshotRowID)
	if err != nil {
		return err
	}
	dest, err := s.app.DB.GetBackupDestination(snap.DestinationID)
	if err != nil {
		return err
	}
	sourceInstance := snapshotSourceInstance(snap)
	if _, err := s.runRestic(ctx, dest, sourceInstance, "forget", snap.SnapshotID, "--prune", "--json"); err != nil {
		return err
	}
	return s.app.DB.DeleteResticSnapshot(snap.ID)
}

type resticEvent struct {
	MessageType         string  `json:"message_type"`
	PercentDone         float64 `json:"percent_done"`
	BytesDone           int64   `json:"bytes_done"`
	TotalBytes          int64   `json:"total_bytes"`
	SnapshotID          string  `json:"snapshot_id"`
	DataAdded           int64   `json:"data_added"`
	TotalBytesProcessed int64   `json:"total_bytes_processed"`
	TotalDuration       float64 `json:"total_duration"`
}

func (s *Service) handleResticBackup(ctx context.Context, job *models.Job) error {
	var p resticBackupPayload
	if err := json.Unmarshal([]byte(job.Payload), &p); err != nil {
		return err
	}
	dest, err := s.app.DB.GetBackupDestination(p.DestinationID)
	if err != nil {
		return err
	}

	s.app.Jobs.Progress(job.ID, 5, "Preparing Restic repository")
	if err := s.ensureResticRepoInit(ctx, dest, p.Instance); err != nil {
		return err
	}

	s.app.Jobs.Progress(job.ID, 12, "Creating uncompressed Incus export")
	// Never feed gzip into restic: uncompressed tars preserve content-defined
	// chunk deduplication across runs and avoid single-core gzip bottlenecks.
	if err := s.app.Incus.CreateBackup(ctx, p.Instance, incusapi.InstanceBackupsPost{
		Name:                 p.BackupName,
		InstanceOnly:         true,
		OptimizedStorage:     false,
		CompressionAlgorithm: "none",
	}); err != nil {
		return fmt.Errorf("create uncompressed backup: %w", err)
	}
	defer func() {
		if derr := s.app.Incus.DeleteBackup(context.WithoutCancel(ctx), p.Instance, p.BackupName); derr != nil {
			s.app.Log.Warn("could not remove temporary incus backup", "backup", p.BackupName, "err", derr)
		}
	}()

	isAdmin := s.destinationOwnerIsAdmin(dest)
	pinnedIP, err := validateDestinationContext(ctx, dest, isAdmin)
	if err != nil {
		return err
	}
	cacheDir := s.resticCacheDir(dest.ID, p.Instance)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	transportOpts, transportEnv, khPath, cleanup, err := prepareResticTransport(dest, isAdmin, pinnedIP)
	if err != nil {
		return err
	}
	defer cleanup()

	resticCtx, cancelRestic := context.WithCancel(ctx)
	defer cancelRestic()

	args := append([]string{"--cache-dir", cacheDir}, transportOpts...)
	args = append(args, "backup", "--stdin", "--stdin-filename", p.Instance+".tar", "--json")

	cmd := exec.CommandContext(resticCtx, s.resticExecutable(), args...)
	cmd.Env = append(s.buildResticEnv(dest, p.Instance), transportEnv...)

	pr, pw := io.Pipe()
	cmd.Stdin = pr
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}

	exportErrCh := make(chan error, 1)
	go func() {
		_, expErr := s.app.Incus.ExportBackupStream(ctx, p.Instance, p.BackupName, pw, nil)
		if expErr != nil {
			// Abort restic so an incomplete Incus export never produces a snapshot.
			cancelRestic()
		}
		exportErrCh <- expErr
	}()

	var summary resticEvent
	scanner := bufio.NewScanner(stdoutPipe)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var ev resticEvent
		if json.Unmarshal(scanner.Bytes(), &ev) != nil {
			continue
		}
		switch ev.MessageType {
		case "status":
			pct := 20 + int(ev.PercentDone*75)
			if pct > 95 {
				pct = 95
			}
			s.app.Jobs.Progress(job.ID, pct, fmt.Sprintf("Streaming to %s (%d%%)", dest.Name, int(ev.PercentDone*100)))
		case "summary":
			summary = ev
		}
	}

	waitErr := cmd.Wait()
	expErr := <-exportErrCh
	if expErr != nil {
		return fmt.Errorf("stream incus export: %w", expErr)
	}
	if waitErr != nil {
		return mapResticError(waitErr, stderr.String())
	}
	s.persistLearnedKnownHosts(dest, khPath)
	if summary.SnapshotID == "" {
		return errors.New("restic finished without reporting a snapshot id")
	}

	_, err = s.app.DB.SaveResticSnapshot(&models.ResticSnapshot{
		DestinationID:  dest.ID,
		InstanceName:   p.Instance,
		SnapshotID:     summary.SnapshotID,
		BackupName:     p.BackupName,
		RepoPrefix:     RepoURLForInstance(dest, p.Instance),
		SizeBytes:      summary.TotalBytesProcessed,
		DataAddedBytes: summary.DataAdded,
		DurationSec:    summary.TotalDuration,
		Status:         "complete",
		CreatedBy:      job.CreatedBy,
	})
	return err
}

func (s *Service) handleResticRestore(ctx context.Context, job *models.Job) error {
	var p resticRestorePayload
	if err := json.Unmarshal([]byte(job.Payload), &p); err != nil {
		return err
	}
	dest, err := s.app.DB.GetBackupDestination(p.DestinationID)
	if err != nil {
		return err
	}
	// Defense in depth: re-check quota before creating a non-existent instance.
	ownerID := job.OwnerID
	if ownerID == 0 {
		ownerID = dest.UserID
	}
	if _, ierr := s.app.Incus.Instance(p.TargetInstance); ierr != nil {
		if limit := s.app.Cfg.MaxInstances; limit > 0 {
			if existing, err := s.app.Incus.Instances(ctx); err == nil && len(existing) >= limit {
				return fmt.Errorf("%w: this console is limited to %d instances", ErrQuota, limit)
			}
		}
		if ownerID > 0 {
			if user, err := s.app.DB.GetUser(ownerID); err == nil && user.MaxInstances > 0 {
				if owned, err := s.app.DB.CountInstancesByOwner(ownerID); err == nil && owned >= user.MaxInstances {
					return fmt.Errorf("%w: this account is limited to %d instances", ErrQuota, user.MaxInstances)
				}
			}
		}
	}

	isAdmin := s.destinationOwnerIsAdmin(dest)
	pinnedIP, err := validateDestinationContext(ctx, dest, isAdmin)
	if err != nil {
		return err
	}
	cacheDir := s.resticCacheDir(dest.ID, p.SourceInstance)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return err
	}
	transportOpts, transportEnv, khPath, cleanup, err := prepareResticTransport(dest, isAdmin, pinnedIP)
	if err != nil {
		return err
	}
	defer cleanup()

	args := append([]string{"--cache-dir", cacheDir}, transportOpts...)
	args = append(args, "dump", p.SnapshotID, p.SourceInstance+".tar")

	cmd := exec.CommandContext(ctx, s.resticExecutable(), args...)
	cmd.Env = append(s.buildResticEnv(dest, p.SourceInstance), transportEnv...)

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}

	dumpErrCh := make(chan error, 1)
	go func() {
		werr := cmd.Wait()
		if werr != nil {
			werr = mapResticError(werr, stderr.String())
		}
		_ = pw.CloseWithError(werr)
		dumpErrCh <- werr
	}()

	outcome, restoreErr := restoreInstanceOpts(ctx, s.app.Incus, p.TargetInstance, pr, p.FailIfExists, func(pct int, msg string) {
		s.app.Jobs.Progress(job.ID, pct, msg)
	})
	_ = pr.Close()
	dumpErr := <-dumpErrCh
	if dumpErr != nil {
		return dumpErr
	}
	s.persistLearnedKnownHosts(dest, khPath)
	if restoreErr != nil {
		return restoreErr
	}
	if outcome.StartErr != nil {
		s.app.Log.Warn("restored instance did not start", "instance", p.TargetInstance, "err", outcome.StartErr)
	}
	// Record console ownership and resource metadata when restoring into a new
	// or previously deleted instance so it appears immediately in the console.
	s.ensureRestoredMeta(p.TargetInstance, p.SourceInstance, ownerID)
	s.app.Jobs.Progress(job.ID, 92, "Waiting for the network")
	if _, err := s.WaitForAddress(ctx, p.TargetInstance); err != nil {
		s.app.Log.Warn("restored instance has no address yet", "instance", p.TargetInstance, "err", err)
	}
	if s.notifier != nil {
		s.notifier.InstanceChanged(ctx, p.TargetInstance)
	}
	return nil
}

func (s *Service) handleResticPrune(ctx context.Context, job *models.Job) error {
	var p resticMaintenancePayload
	if err := json.Unmarshal([]byte(job.Payload), &p); err != nil {
		return err
	}
	dest, err := s.app.DB.GetBackupDestination(p.DestinationID)
	if err != nil {
		return err
	}

	instances := []string{p.Instance}
	if p.Instance == "" {
		instances, err = s.app.DB.DistinctInstancesForDestination(dest.ID)
		if err != nil {
			return err
		}
	}
	if len(instances) == 0 {
		return nil
	}

	const maxConcurrent = 3
	sem := make(chan struct{}, maxConcurrent)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		doneCnt  atomic.Int32
	)
	total := len(instances)
	for _, inst := range instances {
		wg.Add(1)
		sem <- struct{}{}
		go func(instName string) {
			defer wg.Done()
			defer func() { <-sem }()
			if runCtx.Err() != nil {
				return
			}
			destCopy := *dest
			args := []string{
				"forget",
				"--keep-last", strconv.Itoa(maxInt(destCopy.KeepLast, 1)),
				"--keep-daily", strconv.Itoa(maxInt(destCopy.KeepDaily, 0)),
				"--keep-weekly", strconv.Itoa(maxInt(destCopy.KeepWeekly, 0)),
				"--prune",
				"--json",
			}
			if _, err := s.runRestic(runCtx, &destCopy, instName, args...); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				errMu.Unlock()
				return
			}
			// Refresh remaining snapshots so SQLite stays in sync with the repo.
			out, err := s.runRestic(runCtx, &destCopy, instName, "snapshots", "--json")
			if err == nil {
				var snaps []struct {
					ID      string `json:"id"`
					ShortID string `json:"short_id"`
				}
				if json.Unmarshal(out, &snaps) == nil {
					keep := make(map[string]bool, len(snaps)*2)
					for _, sn := range snaps {
						if sn.ID != "" {
							keep[sn.ID] = true
						}
						if sn.ShortID != "" {
							keep[sn.ShortID] = true
						}
					}
					_ = s.app.DB.SyncResticSnapshots(destCopy.ID, instName, keep)
				}
			}
			n := int(doneCnt.Add(1))
			s.app.Jobs.Progress(job.ID, 10+(n*80)/total, fmt.Sprintf("Pruned %s (%d/%d)", instName, n, total))
		}(inst)
	}
	wg.Wait()
	return firstErr
}

func (s *Service) handleResticCheck(ctx context.Context, job *models.Job) error {
	var p resticMaintenancePayload
	if err := json.Unmarshal([]byte(job.Payload), &p); err != nil {
		return err
	}
	dest, err := s.app.DB.GetBackupDestination(p.DestinationID)
	if err != nil {
		return err
	}
	instances, err := s.app.DB.DistinctInstancesForDestination(dest.ID)
	if err != nil {
		return err
	}
	if len(instances) == 0 {
		// There is nothing to read yet, but "Verify" must still prove the
		// repository is reachable: a wrong password or an unreachable SFTP
		// host used to be reported as "ok (no snapshots yet)" and the first
		// real backup then failed with no visible result.
		_, err := s.runRestic(ctx, dest, verifyRepoProbe, "cat", "config")
		switch {
		case err == nil:
			_ = s.app.DB.UpdateBackupDestinationCheck(dest.ID, "ok (empty repository)", time.Now())
			return nil
		case errors.Is(err, errResticNoRepo):
			_ = s.app.DB.UpdateBackupDestinationCheck(dest.ID, "ok (repository reachable, no snapshots yet)", time.Now())
			return nil
		default:
			status := "failed: " + err.Error()
			_ = s.app.DB.UpdateBackupDestinationCheck(dest.ID, status, time.Now())
			return err
		}
	}

	const maxConcurrent = 3
	sem := make(chan struct{}, maxConcurrent)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
		doneCnt  atomic.Int32
	)
	total := len(instances)
	for _, inst := range instances {
		wg.Add(1)
		sem <- struct{}{}
		go func(instName string) {
			defer wg.Done()
			defer func() { <-sem }()
			if runCtx.Err() != nil {
				return
			}
			destCopy := *dest
			if _, err := s.runRestic(runCtx, &destCopy, instName, "check", "--read-data-subset=5%", "--json"); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				errMu.Unlock()
				return
			}
			n := int(doneCnt.Add(1))
			s.app.Jobs.Progress(job.ID, 10+(n*85)/total, fmt.Sprintf("Checked %s (%d/%d)", instName, n, total))
		}(inst)
	}
	wg.Wait()
	if firstErr != nil {
		_ = s.app.DB.UpdateBackupDestinationCheck(dest.ID, "failed: "+firstErr.Error(), time.Now())
		return firstErr
	}
	_ = s.app.DB.UpdateBackupDestinationCheck(dest.ID, "ok", time.Now())
	return nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
