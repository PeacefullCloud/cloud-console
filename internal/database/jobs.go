package database

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/peaceful/cloud-console/internal/models"
)

// CreateJob inserts a queued job.
func (d *DB) CreateJob(j *models.Job) error {
	_, err := d.sql.Exec(`
		INSERT INTO jobs (id, kind, target, payload, status, progress, message, created_by, owner_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.Kind, j.Target, j.Payload, j.Status, j.Progress, j.Message, j.CreatedBy, nullableID(j.OwnerID))
	return err
}

// JobPayload returns the stored payload for a job.
func (d *DB) JobPayload(id string) (string, error) {
	var payload string
	err := d.sql.QueryRow(`SELECT payload FROM jobs WHERE id = ?`, id).Scan(&payload)
	return payload, err
}

// WipeJobPayload blanks a job's stored payload.
func (d *DB) WipeJobPayload(id string) error {
	_, err := d.sql.Exec(`UPDATE jobs SET payload = '' WHERE id = ?`, id)
	return err
}

// WipeFinishedJobPayloads clears payloads left by jobs that ended before
// FinishJob started doing it, so old root passwords do not linger.
func (d *DB) WipeFinishedJobPayloads() (int64, error) {
	res, err := d.sql.Exec(`UPDATE jobs SET payload = '' WHERE payload != '' AND status NOT IN ('queued', 'running')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// StartJob marks a job as running.
func (d *DB) StartJob(id string) error {
	_, err := d.sql.Exec(
		`UPDATE jobs SET status = 'running', started_at = CURRENT_TIMESTAMP WHERE id = ?`, id)
	return err
}

// UpdateJobProgress records progress and a human-readable message.
func (d *DB) UpdateJobProgress(id string, progress int, message string) error {
	_, err := d.sql.Exec(`UPDATE jobs SET progress = ?, message = ? WHERE id = ?`, progress, message, id)
	return err
}

// FinishJob marks a job as done or failed. The payload goes with it: it can
// carry credentials (an instance's root password), and nothing reads it once
// the job is over.
func (d *DB) FinishJob(id, status, message, errMsg string) error {
	_, err := d.sql.Exec(`
		UPDATE jobs SET status = ?, progress = 100, message = ?, error = ?, payload = '', ended_at = CURRENT_TIMESTAMP
		WHERE id = ?`, status, message, errMsg, id)
	return err
}

// GetJob loads a single job.
func (d *DB) GetJob(id string) (*models.Job, error) {
	row := d.sql.QueryRow(`
		SELECT id, kind, target, status, progress, message, error, created_by, COALESCE(owner_id, 0),
		       created_at, started_at, ended_at
		FROM jobs WHERE id = ?`, id)
	return scanJob(row)
}

// ListJobs returns the most recent jobs.
func (d *DB) ListJobs(limit int) ([]models.Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	return d.queryJobs(`ORDER BY created_at DESC LIMIT ?`, limit)
}

// ListJobsScoped returns the most recent jobs the scope may see.
func (d *DB) ListJobsScoped(scope models.Scope, limit int) ([]models.Job, error) {
	if scope.All() {
		return d.ListJobs(limit)
	}
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	return d.queryJobs(`WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?`, scope.UserID, limit)
}

// ListBackupJobsScoped returns backup-related jobs visible to the scope,
// active first and then newest first. Unlike the active-only tracker, this
// keeps finished jobs around so the Backups page can show what happened even
// after navigating away or restarting the console.
func (d *DB) ListBackupJobsScoped(scope models.Scope, limit int) ([]models.Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	where := `(kind LIKE 'backup.%' OR kind LIKE 'restic.%')`
	args := make([]any, 0, 2)
	if !scope.All() {
		where += ` AND owner_id = ?`
		args = append(args, scope.UserID)
	}
	args = append(args, limit)
	clause := `WHERE ` + where + `
		ORDER BY CASE WHEN status IN ('queued', 'running') THEN 0 ELSE 1 END,
		         created_at DESC LIMIT ?`
	return d.queryJobs(clause, args...)
}

// DeleteFinishedBackupJobsScoped removes backup-job history visible to the
// scope. Queued and running jobs are never deleted: the worker still needs
// their rows to record progress and the final result.
func (d *DB) DeleteFinishedBackupJobsScoped(scope models.Scope) (int64, error) {
	query := `DELETE FROM jobs
		WHERE (kind LIKE 'backup.%' OR kind LIKE 'restic.%')
		  AND status NOT IN ('queued', 'running')`
	args := make([]any, 0, 1)
	if !scope.All() {
		query += ` AND owner_id = ?`
		args = append(args, scope.UserID)
	}
	res, err := d.sql.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteJobScoped removes one finished job visible to the scope.
func (d *DB) DeleteJobScoped(scope models.Scope, id string) (int64, error) {
	query := `DELETE FROM jobs WHERE id = ? AND status NOT IN ('queued', 'running')`
	args := []any{id}
	if !scope.All() {
		query += ` AND owner_id = ?`
		args = append(args, scope.UserID)
	}
	res, err := d.sql.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListActiveJobs returns jobs that are queued or running.
func (d *DB) ListActiveJobs() ([]models.Job, error) {
	return d.queryJobs(`WHERE status IN ('queued', 'running') ORDER BY created_at`)
}

// ListActiveJobsWithPayloadByKinds returns queued or running jobs of the given
// kinds along with their stored payloads in a single query, avoiding N+1
// JobPayload lookups.
func (d *DB) ListActiveJobsWithPayloadByKinds(kinds ...string) ([]models.Job, error) {
	if len(kinds) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(kinds))
	args := make([]any, len(kinds))
	for i, k := range kinds {
		placeholders[i] = "?"
		args[i] = k
	}
	rows, err := d.sql.Query(`
		SELECT id, kind, target, payload
		FROM jobs
		WHERE status IN ('queued', 'running') AND kind IN (`+strings.Join(placeholders, ",")+`)
		ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []models.Job
	for rows.Next() {
		var j models.Job
		if err := rows.Scan(&j.ID, &j.Kind, &j.Target, &j.Payload); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ListActiveJobsScoped returns queued or running jobs the scope may see.
func (d *DB) ListActiveJobsScoped(scope models.Scope) ([]models.Job, error) {
	if scope.All() {
		return d.ListActiveJobs()
	}
	return d.queryJobs(`WHERE owner_id = ? AND status IN ('queued', 'running') ORDER BY created_at`, scope.UserID)
}

// ListBackupJobsForInstanceScoped returns backup-related jobs for a single
// instance visible to the scope, active first and then newest first.
func (d *DB) ListBackupJobsForInstanceScoped(scope models.Scope, instanceName string, limit int) ([]models.Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	where := `(kind LIKE 'backup.%' OR kind LIKE 'restic.%') AND target = ?`
	args := []any{instanceName}
	if !scope.All() {
		where += ` AND owner_id = ?`
		args = append(args, scope.UserID)
	}
	args = append(args, limit)
	clause := `WHERE ` + where + `
		ORDER BY CASE WHEN status IN ('queued', 'running') THEN 0 ELSE 1 END,
		         created_at DESC LIMIT ?`
	return d.queryJobs(clause, args...)
}

// ListActiveNonBackupJobsScoped returns queued or running non-backup jobs the
// scope may see. Backup and Restic jobs are tracked on the Backups page and
// inside each instance's Backups tab so mass backups do not clutter /instances.
func (d *DB) ListActiveNonBackupJobsScoped(scope models.Scope) ([]models.Job, error) {
	where := `status IN ('queued', 'running') AND kind NOT LIKE 'backup.%' AND kind NOT LIKE 'restic.%'`
	if scope.All() {
		return d.queryJobs(`WHERE ` + where + ` ORDER BY created_at`)
	}
	return d.queryJobs(`WHERE owner_id = ? AND `+where+` ORDER BY created_at`, scope.UserID)
}

// CountActiveJobsByOwner counts a user's queued or running jobs.
func (d *DB) CountActiveJobsByOwner(ownerID int64) (int, error) {
	var n int
	err := d.sql.QueryRow(
		`SELECT COUNT(1) FROM jobs WHERE owner_id = ? AND status IN ('queued', 'running')`, ownerID).Scan(&n)
	return n, err
}

func (d *DB) queryJobs(clause string, args ...any) ([]models.Job, error) {
	rows, err := d.sql.Query(`
		SELECT id, kind, target, status, progress, message, error, created_by, COALESCE(owner_id, 0),
		       created_at, started_at, ended_at
		FROM jobs `+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []models.Job
	for rows.Next() {
		j, err := scanJobRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

// FailStaleJobs marks jobs that were mid-run at a restart as failed: their
// work was cut off and cannot be resumed. Jobs that never started stay queued
// and are picked up again.
func (d *DB) FailStaleJobs() (int64, error) {
	res, err := d.sql.Exec(`
		UPDATE jobs SET status = 'failed', error = 'interrupted by console restart', payload = '', ended_at = CURRENT_TIMESTAMP
		WHERE status = 'running'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeJobs keeps the job table small.
func (d *DB) PurgeJobs(keep int) error {
	if keep <= 0 {
		keep = 200
	}
	_, err := d.sql.Exec(`
		DELETE FROM jobs WHERE id NOT IN (
			SELECT id FROM jobs ORDER BY created_at DESC LIMIT ?
		)`, keep)
	return err
}

func scanJob(row *sql.Row) (*models.Job, error) {
	j, err := scanJobRows(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}

func scanJobRows(row rowScanner) (*models.Job, error) {
	var j models.Job
	var created, started, ended any
	if err := row.Scan(&j.ID, &j.Kind, &j.Target, &j.Status, &j.Progress, &j.Message, &j.Error,
		&j.CreatedBy, &j.OwnerID, &created, &started, &ended); err != nil {
		return nil, err
	}
	j.CreatedAt = parseTime(created)
	j.StartedAt = nullableTime(started)
	j.EndedAt = nullableTime(ended)
	return &j, nil
}
