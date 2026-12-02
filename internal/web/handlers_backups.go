package web

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/sshkeys"
)

func (s *Server) handleBackupCreate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))

	backupName := strings.TrimSpace(r.FormValue("backup_name"))
	exportToS3 := r.FormValue("export_s3") != ""

	if werr := checkWriteAccess(r); werr != nil {
		s.App.Activity.Record(username, "Create backup", name, backupName, werr)
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", werr, "")
		return
	}

	job, err := s.Backups.EnqueueCreate(username, name, backupName, exportToS3)
	s.App.Activity.Record(username, "Create backup", name, backupName, err)

	if err != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", err, "")
		return
	}

	s.setFlash(w, "ok", "Backup started for "+name+" (job "+job.ID+").")
	http.Redirect(w, r, s.InstanceURL(name)+"?tab=backups", http.StatusSeeOther)
}

func (s *Server) handleBackupDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	backup := r.PathValue("backup")
	username := usernameOf(userFrom(r))
	redirectTo := s.InstanceURL(name) + "?tab=backups"
	if next := safeNext(r.FormValue("next")); next != "/" {
		redirectTo = next
	}

	if werr := checkWriteAccess(r); werr != nil {
		s.App.Activity.Record(username, "Delete backup", name, backup, werr)
		s.finish(w, r, redirectTo, werr, "")
		return
	}
	job, err := s.Backups.EnqueueDelete(username, name, backup)
	s.App.Activity.Record(username, "Delete backup", name, backup, err)
	if err != nil {
		s.finish(w, r, redirectTo, err, "")
		return
	}
	s.setFlash(w, "ok", "Deleting backup "+backup+" (job "+job.ID+").")
	http.Redirect(w, r, redirectTo, http.StatusSeeOther)
}

// resolveRestoreTarget validates the restore mode ("new" vs "overwrite") and
// returns the destination instance name plus whether a brand-new instance is
// being created. Empty restore_mode defaults to overwriting sourceName.
func (s *Server) resolveRestoreTarget(r *http.Request, sourceName string) (string, bool, error) {
	mode := strings.TrimSpace(r.FormValue("restore_mode"))
	if mode == "" || mode == "overwrite" {
		return sourceName, false, nil
	}
	if mode != "new" {
		return "", false, errors.New("invalid restore mode")
	}
	target := strings.ToLower(strings.TrimSpace(r.FormValue("target_instance")))
	if err := instances.ValidateName(target); err != nil {
		return "", false, fmt.Errorf("new instance name: %w", err)
	}
	if target == sourceName {
		return "", false, fmt.Errorf("choose a different name than %s, or select overwrite existing instance", sourceName)
	}
	if s.App.Incus != nil {
		if _, err := s.App.Incus.Instance(target); err == nil {
			return "", false, fmt.Errorf("an instance named %q already exists — choose a different name", target)
		}
	}
	if s.App.DB != nil {
		if _, err := s.App.DB.GetInstanceMeta(target); err == nil {
			return "", false, fmt.Errorf("an instance named %q already exists — choose a different name", target)
		}
	}
	return target, true, nil
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	backup := r.PathValue("backup")
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=backups"
	if next := safeNext(r.FormValue("next")); next != "/" {
		fallback = next
	}

	if werr := checkWriteAccess(r); werr != nil {
		s.App.Activity.Record(username, "Restore backup", name, backup, werr)
		s.finish(w, r, fallback, werr, "")
		return
	}
	if s.Backups.InProgress(name, backup) {
		busy := errors.New("backup " + backup + " is still in progress — wait for it to finish")
		s.App.Activity.Record(username, "Restore backup", name, backup, busy)
		s.finish(w, r, fallback, busy, "")
		return
	}

	target, isNew, err := s.resolveRestoreTarget(r, name)
	if err != nil {
		s.App.Activity.Record(username, "Restore backup", name, backup, err)
		s.finish(w, r, fallback, err, "")
		return
	}

	job, err := s.Backups.EnqueueRestoreTo(username, name, backup, target, isNew)
	s.App.Activity.Record(username, "Restore backup", target, backup, err)

	if err != nil {
		s.finish(w, r, fallback, err, "")
		return
	}

	if isNew {
		s.setFlash(w, "ok", "Restoring backup "+backup+" as new instance "+target+" (job "+job.ID+").")
		http.Redirect(w, r, "/backups?tab=jobs", http.StatusSeeOther)
		return
	}
	s.setFlash(w, "ok", "Restoring "+target+" from "+backup+" (job "+job.ID+").")
	if next := safeNext(r.FormValue("next")); next != "/" {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.InstanceURL(name)+"?tab=backups", http.StatusSeeOther)
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	backup := r.PathValue("backup")
	username := usernameOf(userFrom(r))

	if werr := checkWriteAccess(r); werr != nil {
		s.App.Activity.Record(username, "Export backup", name, backup, werr)
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", werr, "")
		return
	}
	if s.Backups.InProgress(name, backup) {
		busy := errors.New("backup " + backup + " is still in progress — wait for it to finish")
		s.App.Activity.Record(username, "Export backup", name, backup, busy)
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", busy, "")
		return
	}

	job, err := s.Backups.EnqueueExport(username, name, backup)
	s.App.Activity.Record(username, "Export backup", name, backup, err)

	if err != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", err, "")
		return
	}

	s.setFlash(w, "ok", "Exporting "+backup+" to object storage (job "+job.ID+").")
	http.Redirect(w, r, s.InstanceURL(name)+"?tab=backups", http.StatusSeeOther)
}

func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	scope := scopeFrom(r)
	list, err := s.Backups.All(r.Context(), scope)
	if err != nil {
		s.renderError(w, r, "Backups", "backups", err)
		return
	}

	dests, _ := s.App.DB.ListBackupDestinationsScoped(scope)
	snaps, _ := s.App.DB.ListAllResticSnapshotsScoped(scope)

	backupJobs, err := s.App.DB.ListBackupJobsScoped(scope, 50)
	if err != nil {
		s.log.Warn("could not list backup jobs", "err", err)
	}
	activeCount := countActiveJobs(backupJobs)

	var total int64
	instSet := map[string]struct{}{}
	destSet := map[string]struct{}{}
	for _, b := range list {
		total += b.SizeBytes
		if b.InstanceName != "" {
			instSet[b.InstanceName] = struct{}{}
		}
	}
	for _, sn := range snaps {
		total += sn.DataAddedBytes
		if sn.InstanceName != "" {
			instSet[sn.InstanceName] = struct{}{}
		}
		if sn.DestinationName != "" {
			destSet[sn.DestinationName] = struct{}{}
		}
	}
	for _, d := range dests {
		if d.Name != "" {
			destSet[d.Name] = struct{}{}
		}
	}

	data := backupsData{
		baseData:           s.newBase(w, r, "backups", "Backups"),
		Tab:                backupsTab(r.URL.Query().Get("tab")),
		Backups:            list,
		ResticDestinations: dests,
		ResticSnapshots:    snaps,
		BackupJobs:         backupJobs,
		BackupJobsActive:   activeCount > 0,
		ActiveJobCount:     activeCount,
		TotalBackups:       len(list) + len(snaps),
		FilterInstances:    sortedSetKeys(instSet),
		FilterDestinations: sortedSetKeys(destSet),
		S3Enabled:          s.Backups.S3Configured(),
		S3Bucket:           s.Backups.S3Bucket(),
		TotalBytes:         total,
	}
	s.render(w, r, "backups", http.StatusOK, data)
}

func countActiveJobs(jobs []models.Job) int {
	n := 0
	for _, job := range jobs {
		if job.Status == "queued" || job.Status == "running" {
			n++
		}
	}
	return n
}

func sortedSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// handleBackupJobs re-renders the job card for HTMX polling. The card polls
// itself quickly while work is in flight and slowly once everything settles,
// so progress updates live but an idle page does not spam requests.
func (s *Server) handleBackupJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.App.DB.ListBackupJobsScoped(scopeFrom(r), 50)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	activeCount := countActiveJobs(jobs)
	if err := s.Renderer.RenderPartial(w, "backups", "backup_jobs", backupJobsData{
		BackupJobs:       jobs,
		BackupJobsActive: activeCount > 0,
		ActiveJobCount:   activeCount,
		CSRF:             csrfFrom(r),
		User:             userFrom(r),
	}); err != nil {
		s.log.Error("render backup jobs", "err", err)
	}
}

// handleBackupJobsClear drops finished backup-job records from the page. Active
// jobs stay untouched so the worker can still report their result.
func (s *Server) handleBackupJobsClear(w http.ResponseWriter, r *http.Request) {
	username := usernameOf(userFrom(r))
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, "/backups?tab=jobs", werr, "")
		return
	}
	n, err := s.App.DB.DeleteFinishedBackupJobsScoped(scopeFrom(r))
	s.App.Activity.Record(username, "Clear backup jobs", "", strconv.FormatInt(n, 10), err)
	msg := fmt.Sprintf("Cleared %d finished backup job(s).", n)
	s.finish(w, r, "/backups?tab=jobs", err, msg)
}

// handleInstanceBackupJobs re-renders the per-instance backup progress card
// inside an instance's Backups tab for HTMX live polling.
func (s *Server) handleInstanceBackupJobs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	jobs, err := s.App.DB.ListBackupJobsForInstanceScoped(scopeFrom(r), name, 10)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	active := hasActiveJob(jobs)
	if err := s.Renderer.RenderPartial(w, "instance", "instance_backup_jobs", instanceBackupJobsData{
		Inst:             &instances.Instance{Name: name},
		BackupJobs:       jobs,
		BackupJobsActive: active,
		CSRF:             csrfFrom(r),
		User:             userFrom(r),
	}); err != nil {
		s.log.Error("render instance backup jobs", "instance", name, "err", err)
	}
}

func hasActiveJob(jobs []models.Job) bool {
	for _, job := range jobs {
		if job.Status == "queued" || job.Status == "running" {
			return true
		}
	}
	return false
}

// handleBackupJobDelete removes a single finished job record.
func (s *Server) handleBackupJobDelete(w http.ResponseWriter, r *http.Request) {
	username := usernameOf(userFrom(r))
	redirectTo := "/backups?tab=jobs"
	if next := safeNext(r.FormValue("next")); next != "/" {
		redirectTo = next
	}
	id := r.PathValue("jobid")
	if !pathJobID.MatchString(id) {
		s.finish(w, r, redirectTo, errors.New("invalid job id"), "")
		return
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, redirectTo, werr, "")
		return
	}
	n, err := s.App.DB.DeleteJobScoped(scopeFrom(r), id)
	if err == nil && n == 0 {
		err = errors.New("job not found or still running")
	}
	s.App.Activity.Record(username, "Delete backup job", id, "", err)
	s.finish(w, r, redirectTo, err, "Backup job removed.")
}

func (s *Server) destinationAllowed(r *http.Request, id int64) (*models.BackupDestination, error) {
	dest, err := s.App.DB.GetBackupDestination(id)
	if err != nil {
		return nil, errors.New("backup destination not found")
	}
	scope := scopeFrom(r)
	if !scope.All() && dest.UserID != scope.UserID {
		return nil, errors.New("you do not own that backup destination")
	}
	return dest, nil
}

func (s *Server) handleBackupDestinationCreate(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.App.Activity.Record(user.Username, "Add backup destination", "", "", werr)
		s.finish(w, r, "/backups?tab=destinations", werr, "")
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	kind := strings.TrimSpace(r.FormValue("kind"))
	repoURL := strings.TrimSpace(r.FormValue("repo_url"))
	repoPass := r.FormValue("repo_password")
	if name == "" || repoURL == "" || repoPass == "" {
		s.finish(w, r, "/backups?tab=destinations", errors.New("name, repository URL and encryption password are required"), "")
		return
	}
	if kind != "s3" && kind != "sftp" && kind != "local" {
		s.finish(w, r, "/backups?tab=destinations", errors.New("destination kind must be s3, sftp or local"), "")
		return
	}

	keepLast, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("keep_last")))
	keepDaily, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("keep_daily")))
	keepWeekly, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("keep_weekly")))
	if keepLast <= 0 {
		keepLast = 7
	}
	if keepDaily < 0 {
		keepDaily = 0
	}
	if keepWeekly < 0 {
		keepWeekly = 0
	}

	dest := &models.BackupDestination{
		UserID:        user.ID,
		Name:          name,
		Kind:          kind,
		RepoURL:       repoURL,
		RepoPassword:  repoPass,
		S3AccessKey:   strings.TrimSpace(r.FormValue("s3_access_key")),
		S3SecretKey:   strings.TrimSpace(r.FormValue("s3_secret_key")),
		S3Region:      strings.TrimSpace(r.FormValue("s3_region")),
		SSHKnownHosts: strings.TrimSpace(r.FormValue("ssh_known_hosts")),
		SFTPPassword:  r.FormValue("sftp_password"),
		KeepLast:      keepLast,
		KeepDaily:     keepDaily,
		KeepWeekly:    keepWeekly,
	}

	if err := backups.ValidateDestination(dest, auth.CanAdmin(user.Role)); err != nil {
		s.App.Activity.Record(user.Username, "Add backup destination", name, kind, err)
		s.finish(w, r, "/backups?tab=destinations", err, "")
		return
	}

	if kind == "sftp" && dest.SFTPPassword == "" {
		// Password-based SFTP (e.g. Hetzner Storage Box) needs no keypair.
		pub, priv, _, err := sshkeys.Generate("cloud-console-restic-" + user.Username)
		if err != nil {
			s.finish(w, r, "/backups?tab=destinations", err, "")
			return
		}
		dest.SSHPublicKey = pub
		dest.SSHPrivateKey = priv
	}

	_, err := s.App.DB.CreateBackupDestination(dest)
	s.App.Activity.Record(user.Username, "Add backup destination", name, kind, err)
	msg := "Backup destination " + name + " added."
	if kind == "sftp" && err == nil {
		if dest.SFTPPassword != "" {
			msg = "SFTP destination " + name + " added using password authentication."
		} else {
			msg = "SFTP destination " + name + " added. Copy its SSH public key into your storage server's authorized_keys."
		}
	}
	s.finish(w, r, "/backups?tab=destinations", err, msg)
}

func (s *Server) handleBackupDestinationDelete(w http.ResponseWriter, r *http.Request) {
	username := usernameOf(userFrom(r))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.finish(w, r, "/backups?tab=destinations", errors.New("invalid destination"), "")
		return
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, "/backups?tab=destinations", werr, "")
		return
	}
	dest, err := s.destinationAllowed(r, id)
	if err == nil {
		err = s.App.DB.DeleteBackupDestination(dest.ID)
	}
	s.App.Activity.Record(username, "Delete backup destination", strconv.FormatInt(id, 10), "", err)
	s.finish(w, r, "/backups?tab=destinations", err, "Backup destination removed.")
}

func (s *Server) handleBackupDestinationCheck(w http.ResponseWriter, r *http.Request) {
	username := usernameOf(userFrom(r))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.finish(w, r, "/backups?tab=destinations", errors.New("invalid destination"), "")
		return
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, "/backups?tab=destinations", werr, "")
		return
	}
	dest, err := s.destinationAllowed(r, id)
	if err != nil {
		s.finish(w, r, "/backups?tab=destinations", err, "")
		return
	}
	job, err := s.Backups.EnqueueResticCheck(username, dest.ID)
	s.App.Activity.Record(username, "Verify backup destination", dest.Name, "", err)
	if err != nil {
		s.finish(w, r, "/backups?tab=destinations", err, "")
		return
	}
	s.setFlash(w, "ok", "Verifying "+dest.Name+" (job "+job.ID+").")
	http.Redirect(w, r, "/backups?tab=jobs", http.StatusSeeOther)
}

func (s *Server) handleBackupDestinationPrune(w http.ResponseWriter, r *http.Request) {
	username := usernameOf(userFrom(r))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.finish(w, r, "/backups?tab=destinations", errors.New("invalid destination"), "")
		return
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, "/backups?tab=destinations", werr, "")
		return
	}
	dest, err := s.destinationAllowed(r, id)
	if err != nil {
		s.finish(w, r, "/backups?tab=destinations", err, "")
		return
	}
	job, err := s.Backups.EnqueueResticPrune(username, dest.ID, "")
	s.App.Activity.Record(username, "Prune backup destination", dest.Name, "", err)
	if err != nil {
		s.finish(w, r, "/backups?tab=destinations", err, "")
		return
	}
	s.setFlash(w, "ok", "Pruning "+dest.Name+" according to retention policy (job "+job.ID+").")
	http.Redirect(w, r, "/backups?tab=jobs", http.StatusSeeOther)
}

func (s *Server) handleResticBackupCreate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", werr, "")
		return
	}
	destID, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("destination_id")), 10, 64)
	if err != nil || destID <= 0 {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", errors.New("select a backup destination"), "")
		return
	}
	dest, err := s.destinationAllowed(r, destID)
	if err != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", err, "")
		return
	}
	backupName := strings.TrimSpace(r.FormValue("backup_name"))
	job, err := s.Backups.EnqueueResticBackup(username, name, dest.ID, backupName)
	s.App.Activity.Record(username, "Restic backup", name, dest.Name, err)
	if err != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=backups", err, "")
		return
	}
	s.setFlash(w, "ok", "Restic backup to "+dest.Name+" started (job "+job.ID+").")
	http.Redirect(w, r, s.InstanceURL(name)+"?tab=backups", http.StatusSeeOther)
}

func (s *Server) handleResticSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=backups"
	if next := safeNext(r.FormValue("next")); next != "/" {
		fallback = next
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, fallback, werr, "")
		return
	}
	snapRowID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || snapRowID <= 0 {
		s.finish(w, r, fallback, errors.New("invalid snapshot"), "")
		return
	}
	snap, err := s.App.DB.GetResticSnapshot(snapRowID)
	if err != nil || snap.InstanceName != name {
		s.finish(w, r, fallback, errors.New("snapshot not found"), "")
		return
	}
	if _, err := s.destinationAllowed(r, snap.DestinationID); err != nil {
		s.finish(w, r, fallback, err, "")
		return
	}
	target, isNew, err := s.resolveRestoreTarget(r, name)
	if err != nil {
		s.App.Activity.Record(username, "Restic restore", name, snap.SnapshotID, err)
		s.finish(w, r, fallback, err, "")
		return
	}
	job, err := s.Backups.EnqueueResticRestoreOpts(username, snap.ID, target, isNew)
	s.App.Activity.Record(username, "Restic restore", target, snap.SnapshotID, err)
	if err != nil {
		s.finish(w, r, fallback, err, "")
		return
	}
	if isNew {
		s.setFlash(w, "ok", "Restoring snapshot "+snap.SnapshotID+" as new instance "+target+" (job "+job.ID+").")
		http.Redirect(w, r, "/backups?tab=jobs", http.StatusSeeOther)
		return
	}
	s.setFlash(w, "ok", "Restoring "+target+" from snapshot "+snap.SnapshotID+" (job "+job.ID+").")
	if next := safeNext(r.FormValue("next")); next != "/" {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, s.InstanceURL(name)+"?tab=backups", http.StatusSeeOther)
}

func (s *Server) handleResticSnapshotDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	redirectTo := s.InstanceURL(name) + "?tab=backups"
	if next := safeNext(r.FormValue("next")); next != "/" {
		redirectTo = next
	}
	if werr := checkWriteAccess(r); werr != nil {
		s.finish(w, r, redirectTo, werr, "")
		return
	}
	snapRowID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || snapRowID <= 0 {
		s.finish(w, r, redirectTo, errors.New("invalid snapshot"), "")
		return
	}
	snap, err := s.App.DB.GetResticSnapshot(snapRowID)
	if err != nil || snap.InstanceName != name {
		s.finish(w, r, redirectTo, errors.New("snapshot not found"), "")
		return
	}
	if _, err := s.destinationAllowed(r, snap.DestinationID); err != nil {
		s.finish(w, r, redirectTo, err, "")
		return
	}
	job, err := s.Backups.EnqueueResticDelete(username, snap.ID)
	s.App.Activity.Record(username, "Delete Restic snapshot", name, snap.SnapshotID, err)
	if err != nil {
		s.finish(w, r, redirectTo, err, "")
		return
	}
	s.setFlash(w, "ok", "Deleting off-site snapshot "+snap.SnapshotID+" (job "+job.ID+").")
	http.Redirect(w, r, redirectTo, http.StatusSeeOther)
}
