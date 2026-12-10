package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/database"
	"github.com/peaceful/cloud-console/internal/domains"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/monitoring"
	"github.com/peaceful/cloud-console/internal/snapshots"
)

// Deps bundles the services exposed by the REST API.
type Deps struct {
	App        *core.App
	Instances  *instances.Service
	Domains    *domains.Service
	Snapshots  *snapshots.Service
	Backups    *backups.Service
	Monitoring *monitoring.Service
	Version    string
}

// Server serves the /api/v1/* REST endpoints.
type Server struct {
	Deps
	mux *http.ServeMux
}

// New constructs the REST API server and registers all v1 routes.
func New(deps Deps) *Server {
	s := &Server{
		Deps: deps,
		mux:  http.NewServeMux(),
	}
	s.routes()
	return s
}

// Handler returns the Bearer-authenticated http.Handler for /api/v1/*.
func (s *Server) Handler() http.Handler {
	return BearerAuth(s.App.Auth, s.mux)
}

func (s *Server) routes() {
	m := s.mux

	// Identity & host
	m.HandleFunc("GET /api/v1/me", s.handleMe)
	m.HandleFunc("GET /api/v1/host", s.handleHost)
	m.HandleFunc("GET /api/v1/images", s.handleImages)

	// Instances
	m.HandleFunc("GET /api/v1/instances", s.handleListInstances)
	m.HandleFunc("POST /api/v1/instances", s.handleCreateInstance)
	m.HandleFunc("GET /api/v1/instances/{name}", s.handleGetInstance)
	m.HandleFunc("DELETE /api/v1/instances/{name}", s.handleDeleteInstance)
	m.HandleFunc("POST /api/v1/instances/{name}/actions", s.handleInstanceAction)
	m.HandleFunc("PATCH /api/v1/instances/{name}/limits", s.handleInstanceLimits)
	m.HandleFunc("POST /api/v1/instances/{name}/rebuild", s.handleInstanceRebuild)
	m.HandleFunc("POST /api/v1/instances/{name}/rename", s.handleInstanceRename)
	m.HandleFunc("PUT /api/v1/instances/{name}/notes", s.handleInstanceNotes)
	m.HandleFunc("GET /api/v1/instances/{name}/metrics", s.handleInstanceMetrics)

	// Domains
	m.HandleFunc("GET /api/v1/domains", s.handleListDomains)
	m.HandleFunc("GET /api/v1/instances/{name}/domains", s.handleListInstanceDomains)
	m.HandleFunc("POST /api/v1/instances/{name}/domains", s.handleAddDomain)
	m.HandleFunc("DELETE /api/v1/domains/{id}", s.handleDeleteDomain)

	// Port forwards & dedicated IPs
	m.HandleFunc("GET /api/v1/port-forwards", s.handleListPortForwards)
	m.HandleFunc("GET /api/v1/instances/{name}/port-forwards", s.handleListInstancePortForwards)
	m.HandleFunc("POST /api/v1/instances/{name}/port-forwards", s.handleAddPortForward)
	m.HandleFunc("DELETE /api/v1/instances/{name}/port-forwards/{id...}", s.handleDeletePortForward)
	m.HandleFunc("GET /api/v1/dedicated-ips", s.handleListDedicatedIPs)
	m.HandleFunc("POST /api/v1/dedicated-ips/{id}/assign", s.handleAssignDedicatedIP)
	m.HandleFunc("POST /api/v1/dedicated-ips/{id}/unassign", s.handleUnassignDedicatedIP)

	// Snapshots
	m.HandleFunc("GET /api/v1/snapshots", s.handleListSnapshots)
	m.HandleFunc("GET /api/v1/instances/{name}/snapshots", s.handleListInstanceSnapshots)
	m.HandleFunc("POST /api/v1/instances/{name}/snapshots", s.handleCreateSnapshot)
	m.HandleFunc("POST /api/v1/instances/{name}/snapshots/{snapshot}/restore", s.handleRestoreSnapshot)
	m.HandleFunc("DELETE /api/v1/instances/{name}/snapshots/{snapshot}", s.handleDeleteSnapshot)

	// Backups & Restic
	m.HandleFunc("GET /api/v1/backups", s.handleListBackups)
	m.HandleFunc("GET /api/v1/instances/{name}/backups", s.handleListInstanceBackups)
	m.HandleFunc("POST /api/v1/instances/{name}/backups", s.handleCreateBackup)
	m.HandleFunc("POST /api/v1/instances/{name}/backups/{backup}/restore", s.handleRestoreBackup)
	m.HandleFunc("DELETE /api/v1/instances/{name}/backups/{backup}", s.handleDeleteBackup)
	m.HandleFunc("GET /api/v1/backup-destinations", s.handleListBackupDestinations)
	m.HandleFunc("POST /api/v1/backup-destinations/{id}/check", s.handleCheckBackupDestination)
	m.HandleFunc("POST /api/v1/backup-destinations/{id}/prune", s.handlePruneBackupDestination)
	m.HandleFunc("GET /api/v1/restic-snapshots", s.handleListResticSnapshots)
	m.HandleFunc("POST /api/v1/restic-snapshots/{id}/restore", s.handleRestoreResticSnapshot)
	m.HandleFunc("DELETE /api/v1/restic-snapshots/{id}", s.handleDeleteResticSnapshot)
	m.HandleFunc("POST /api/v1/instances/{name}/restic-backups", s.handleCreateResticBackup)

	// Jobs & Activity
	m.HandleFunc("GET /api/v1/jobs", s.handleListJobs)
	m.HandleFunc("GET /api/v1/jobs/{id}", s.handleGetJob)
	m.HandleFunc("GET /api/v1/jobs/{id}/stream", s.handleStreamJob)
	m.HandleFunc("GET /api/v1/activity", s.handleListActivity)

	// Users (admin)
	m.HandleFunc("GET /api/v1/users", s.handleListUsers)
	m.HandleFunc("GET /api/v1/users/security-audit", s.handleUserSecurityAudit)
	m.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	m.HandleFunc("DELETE /api/v1/users/{id}", s.handleDeleteUser)
	m.HandleFunc("PATCH /api/v1/users/{id}/quota", s.handleUpdateUserQuota)
	m.HandleFunc("POST /api/v1/users/{id}/totp/clear", s.handleClearUserTOTP)

	// SSH keys & API tokens
	m.HandleFunc("GET /api/v1/ssh-keys", s.handleListSSHKeys)
	m.HandleFunc("POST /api/v1/ssh-keys", s.handleCreateSSHKey)
	m.HandleFunc("DELETE /api/v1/ssh-keys/{id}", s.handleDeleteSSHKey)
	m.HandleFunc("GET /api/v1/tokens", s.handleListTokens)
	m.HandleFunc("POST /api/v1/tokens", s.handleCreateToken)
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.handleDeleteToken)
}

func principalOf(r *http.Request) Principal {
	p, _ := PrincipalFromContext(r.Context())
	return p
}

func (s *Server) requireWrite(w http.ResponseWriter, p Principal) bool {
	if !p.CanWrite() {
		WriteError(w, http.StatusForbidden, "forbidden", "write scope and operator/admin role required")
		return false
	}
	return true
}

func (s *Server) requireAdmin(w http.ResponseWriter, p Principal) bool {
	if !p.CanAdmin() {
		WriteError(w, http.StatusForbidden, "forbidden", "administrator role required")
		return false
	}
	return true
}

func (s *Server) requireAdminWrite(w http.ResponseWriter, p Principal) bool {
	if !p.CanAdminWrite() {
		WriteError(w, http.StatusForbidden, "forbidden", "administrator role and write token scope required")
		return false
	}
	return true
}

// checkInstanceAccess enforces tenant isolation on instance-scoped routes.
// Non-owners receive 404 so instance names cannot be enumerated across tenants.
func (s *Server) checkInstanceAccess(w http.ResponseWriter, p Principal, name string) bool {
	if !CheckInstanceAccess(s.App.DB, p.Scope, name) {
		WriteError(w, http.StatusNotFound, "not_found", "instance not found")
		return false
	}
	return true
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, instances.ErrNotFound),
		errors.Is(err, domains.ErrNotFound),
		errors.Is(err, snapshots.ErrNotFound),
		errors.Is(err, backups.ErrNotFound),
		errors.Is(err, database.ErrNotFound):
		WriteError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, instances.ErrNameInUse),
		errors.Is(err, snapshots.ErrNameInUse),
		errors.Is(err, instances.ErrBusy):
		WriteError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, instances.ErrInvalidName),
		errors.Is(err, instances.ErrInvalidSpec),
		errors.Is(err, instances.ErrLimitsTooBig),
		errors.Is(err, domains.ErrInvalid),
		errors.Is(err, snapshots.ErrInvalid):
		WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, instances.ErrQuota),
		errors.Is(err, backups.ErrQuota):
		WriteError(w, http.StatusForbidden, "quota_exceeded", err.Error())
	default:
		WriteError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func queryInt(r *http.Request, key string, def, minVal, maxVal int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}
