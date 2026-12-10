package api

import (
	"context"
	"strings"
	"time"

	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/monitoring"
)

// BackupDestinationView is the secret-redacted representation of a Restic
// backup destination shared by REST and MCP responses.
type BackupDestinationView struct {
	ID              int64      `json:"id"`
	UserID          int64      `json:"user_id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	RepoURL         string     `json:"repo_url"`
	S3Region        string     `json:"s3_region,omitempty"`
	KeepLast        int        `json:"keep_last"`
	KeepDaily       int        `json:"keep_daily"`
	KeepWeekly      int        `json:"keep_weekly"`
	LastCheckedAt   *time.Time `json:"last_checked_at,omitempty"`
	LastCheckStatus string     `json:"last_check_status,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// UserSecurityAudit summarizes console user 2FA adoption, roles, and auth methods.
type UserSecurityAudit struct {
	TotalUsers      int            `json:"total_users"`
	UsersWith2FA    int            `json:"users_with_2fa"`
	UsersWithout2FA []UserView     `json:"users_without_2fa"`
	Without2FACount int            `json:"without_2fa_count"`
	NeverLoggedIn   []string       `json:"never_logged_in"`
	ByRole          map[string]int `json:"by_role"`
	ByAuthMethod    map[string]int `json:"by_auth_method"`
}

// CheckInstanceAccess reports whether scope is allowed to access the named instance.
func CheckInstanceAccess(db *database.DB, scope models.Scope, name string) bool {
	if scope.All() {
		return true
	}
	meta, err := db.GetInstanceMeta(name)
	return err == nil && scope.CanAccessOwner(meta.OwnerID)
}

// ApplyCreateDefaults fills sensible CPU, memory, and disk defaults for new instances.
func ApplyCreateDefaults(req *instances.CreateRequest) {
	if req.CPU == 0 {
		req.CPU = 1
	}
	if req.MemoryMB == 0 {
		req.MemoryMB = 1024
	}
	if req.DiskGB == 0 {
		if req.Kind == instances.KindVM {
			req.DiskGB = instances.MinVMDiskGB
		} else {
			req.DiskGB = 10
		}
	}
}

// FilterInstances filters a list of instances by substring query and/or status.
func FilterInstances(list []instances.Instance, query, status string) []instances.Instance {
	q := strings.ToLower(strings.TrimSpace(query))
	sf := strings.ToLower(strings.TrimSpace(status))
	if q == "" && sf == "" {
		return list
	}
	filtered := make([]instances.Instance, 0, len(list))
	for _, inst := range list {
		if sf != "" && strings.ToLower(inst.Status) != sf {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(inst.Name), q) &&
			!strings.Contains(strings.ToLower(inst.ImageLabel), q) &&
			!strings.Contains(strings.ToLower(inst.IP), q) &&
			!strings.Contains(strings.ToLower(inst.PrimaryHost), q) {
			continue
		}
		filtered = append(filtered, inst)
	}
	return filtered
}

// FilterPortForwards lists port forwards visible within scope, optionally for one instance.
func FilterPortForwards(ctx context.Context, instSvc *instances.Service, db *database.DB, scope models.Scope, instFilter string) []instances.PortForward {
	raw := instSvc.ListPortForwards(ctx, instFilter)
	if scope.All() || instFilter != "" {
		return raw
	}
	owned := map[string]bool{}
	if metas, err := db.ListInstanceMetaScoped(scope); err == nil {
		for _, m := range metas {
			owned[m.Name] = true
		}
	}
	filtered := make([]instances.PortForward, 0, len(raw))
	for _, pf := range raw {
		if owned[pf.InstanceName] {
			filtered = append(filtered, pf)
		}
	}
	return filtered
}

// FilterJobs returns jobs visible within scope filtered by optional status and target.
func FilterJobs(db *database.DB, scope models.Scope, status, target string, limit int) ([]models.Job, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	sf := strings.ToLower(strings.TrimSpace(status))
	tf := strings.TrimSpace(target)

	fetchLimit := limit
	if sf != "" || tf != "" {
		if fetchLimit < 200 {
			fetchLimit = 200
		}
	}

	raw, err := db.ListJobsScoped(scope, fetchLimit)
	if err != nil {
		return nil, err
	}
	out := make([]models.Job, 0, len(raw))
	for _, j := range raw {
		if sf != "" && strings.ToLower(j.Status) != sf {
			continue
		}
		if tf != "" && j.Target != tf {
			continue
		}
		out = append(out, j)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// FilterUsers lists console users redacted to UserView, filtered by optional role and TOTP state.
// totpFilter accepts "", "true", or "false".
func FilterUsers(db *database.DB, role, totpFilter string) ([]UserView, error) {
	users, err := db.ListUsers()
	if err != nil {
		return nil, err
	}
	rf := strings.ToLower(strings.TrimSpace(role))
	tf := strings.ToLower(strings.TrimSpace(totpFilter))

	out := make([]UserView, 0, len(users))
	for _, u := range users {
		if rf != "" && strings.ToLower(u.Role) != rf {
			continue
		}
		if tf == "true" && !u.TOTPEnabled {
			continue
		}
		if tf == "false" && u.TOTPEnabled {
			continue
		}
		out = append(out, toUserView(u))
	}
	return out, nil
}

// BuildUserSecurityAudit computes a workspace-wide user 2FA and account security summary.
func BuildUserSecurityAudit(db *database.DB) (*UserSecurityAudit, error) {
	users, err := db.ListUsers()
	if err != nil {
		return nil, err
	}
	audit := &UserSecurityAudit{
		TotalUsers:      len(users),
		UsersWithout2FA: []UserView{},
		NeverLoggedIn:   []string{},
		ByRole:          map[string]int{},
		ByAuthMethod:    map[string]int{},
	}
	for _, u := range users {
		audit.ByRole[u.Role]++
		audit.ByAuthMethod[u.AuthMethod]++
		if u.TOTPEnabled {
			audit.UsersWith2FA++
		} else {
			audit.UsersWithout2FA = append(audit.UsersWithout2FA, toUserView(u))
		}
		if u.LastLoginAt == nil {
			audit.NeverLoggedIn = append(audit.NeverLoggedIn, u.Username)
		}
	}
	audit.Without2FACount = len(audit.UsersWithout2FA)
	return audit, nil
}

// RedactBackupDestinations strips sealed secrets from BackupDestination records.
func RedactBackupDestinations(dests []models.BackupDestination) []BackupDestinationView {
	out := make([]BackupDestinationView, 0, len(dests))
	for _, d := range dests {
		out = append(out, BackupDestinationView{
			ID:              d.ID,
			UserID:          d.UserID,
			Name:            d.Name,
			Kind:            d.Kind,
			RepoURL:         d.RepoURL,
			S3Region:        d.S3Region,
			KeepLast:        d.KeepLast,
			KeepDaily:       d.KeepDaily,
			KeepWeekly:      d.KeepWeekly,
			LastCheckedAt:   d.LastCheckedAt,
			LastCheckStatus: d.LastCheckStatus,
			CreatedAt:       d.CreatedAt,
		})
	}
	return out
}

// ParseMetricsWindow parses a friendly metrics window string into a duration.
func ParseMetricsWindow(raw string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "six", "6h":
		return 6 * monitoring.WindowHour
	case "day", "24h", "1d":
		return monitoring.WindowDay
	case "week", "7d", "1w":
		return monitoring.WindowWeek
	case "month", "30d", "1m":
		return monitoring.WindowMonth
	default:
		return monitoring.WindowHour
	}
}
