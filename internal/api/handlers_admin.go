package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/sshkeys"
)

// UserView is the API representation of a console user, omitting password hash
// and TOTP secret.
type UserView struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	Role         string     `json:"role"`
	AuthMethod   string     `json:"auth_method"`
	MaxInstances int        `json:"max_instances"`
	TOTPEnabled  bool       `json:"totp_enabled"`
	CreatedAt    time.Time  `json:"created_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

func toUserView(u models.User) UserView {
	return UserView{
		ID:           u.ID,
		Username:     u.Username,
		Role:         u.Role,
		AuthMethod:   u.AuthMethod,
		MaxInstances: u.MaxInstances,
		TOTPEnabled:  u.TOTPEnabled,
		CreatedAt:    u.CreatedAt,
		LastLoginAt:  u.LastLoginAt,
	}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	WriteJSON(w, http.StatusOK, map[string]any{
		"user":  toUserView(*p.User),
		"token": p.Token,
	})
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	limit := queryInt(r, "limit", 50, 1, 500)
	out, err := FilterJobs(s.App.DB, p.Scope, r.URL.Query().Get("status"), r.URL.Query().Get("target"), limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"jobs":  out,
		"count": len(out),
	})
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := r.PathValue("id")
	job, err := s.App.DB.GetJob(id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if !p.Scope.CanAccessOwner(job.OwnerID) {
		WriteError(w, http.StatusNotFound, "not_found", "job not found")
		return
	}
	WriteJSON(w, http.StatusOK, job)
}

// handleStreamJob streams Server-Sent Events (SSE) for a background job until
// it reaches a terminal state ("done" or "failed") or the client disconnects.
func (s *Server) handleStreamJob(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := r.PathValue("id")
	job, err := s.App.DB.GetJob(id)
	if err != nil || !p.Scope.CanAccessOwner(job.OwnerID) {
		WriteError(w, http.StatusNotFound, "not_found", "job not found")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		WriteError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming")
		return
	}

	// Clear the HTTP server's write deadline so long-running jobs can stream.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	sendEvent := func(event string, j *models.Job) bool {
		b, merr := json.Marshal(j)
		if merr != nil {
			return false
		}
		if _, werr := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); werr != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	isTerminal := func(status string) bool {
		return status == "done" || status == "failed"
	}

	lastSig := fmt.Sprintf("%s|%d|%s|%s", job.Status, job.Progress, job.Message, job.Error)
	if isTerminal(job.Status) {
		sendEvent(job.Status, job)
		return
	}
	if !sendEvent("job", job) {
		return
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			cur, gerr := s.App.DB.GetJob(id)
			if gerr != nil {
				return
			}
			sig := fmt.Sprintf("%s|%d|%s|%s", cur.Status, cur.Progress, cur.Message, cur.Error)
			if isTerminal(cur.Status) {
				sendEvent(cur.Status, cur)
				return
			}
			if sig != lastSig {
				lastSig = sig
				if !sendEvent("job", cur) {
					return
				}
			}
		}
	}
}

func (s *Server) handleListActivity(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	limit := queryInt(r, "limit", 50, 1, 500)
	offset := queryInt(r, "offset", 0, 0, 100000)

	list, err := s.App.DB.ListActivityScoped(p.Scope, limit, offset)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"activity": list,
		"count":    len(list),
	})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdmin(w, p) {
		return
	}
	out, err := FilterUsers(s.App.DB, r.URL.Query().Get("role"), r.URL.Query().Get("totp_enabled"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"users": out,
		"count": len(out),
	})
}

func (s *Server) handleUserSecurityAudit(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdmin(w, p) {
		return
	}
	audit, err := BuildUserSecurityAudit(s.App.DB)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, audit)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}

	var body struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		Role         string `json:"role"`
		MaxInstances int    `json:"max_instances"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	username := strings.TrimSpace(body.Username)
	if username == "" {
		WriteError(w, http.StatusBadRequest, "invalid_request", "username is required")
		return
	}
	if len(body.Password) < 8 {
		WriteError(w, http.StatusBadRequest, "invalid_request", "password must be at least 8 characters")
		return
	}
	role := strings.ToLower(strings.TrimSpace(body.Role))
	if role == "" {
		role = auth.RoleOperator
	}
	if role != auth.RoleAdmin && role != auth.RoleOperator && role != auth.RoleViewer {
		WriteError(w, http.StatusBadRequest, "invalid_request", "role must be admin, operator, or viewer")
		return
	}

	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	user, err := s.App.DB.CreateUser(username, hash, role)
	if err == nil && body.MaxInstances > 0 {
		_ = s.App.DB.SetUserQuota(user.ID, body.MaxInstances)
		user.MaxInstances = body.MaxInstances
	}
	s.App.Activity.Record(p.Username(), "Create user", username, role, err)
	if err != nil {
		WriteError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	WriteJSON(w, http.StatusCreated, toUserView(*user))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	if id == p.User.ID {
		WriteError(w, http.StatusBadRequest, "invalid_request", "cannot delete your own account")
		return
	}
	u, err := s.App.DB.GetUser(id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	err = s.App.DB.DeleteUser(id)
	s.App.Activity.Record(p.Username(), "Delete user", u.Username, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": id, "username": u.Username})
}

func (s *Server) handleUpdateUserQuota(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	var body struct {
		MaxInstances int `json:"max_instances"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	err = s.App.DB.SetUserQuota(id, body.MaxInstances)
	s.App.Activity.Record(p.Username(), "Update user quota", strconv.FormatInt(id, 10), strconv.Itoa(body.MaxInstances), err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"user_id": id, "max_instances": body.MaxInstances})
}

func (s *Server) handleClearUserTOTP(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	u, err := s.App.DB.GetUser(id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	err = s.App.DB.ClearTOTP(id)
	s.App.Activity.Record(p.Username(), "Clear user 2FA", u.Username, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"user_id": id, "totp_enabled": false})
}

func (s *Server) handleListSSHKeys(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	keys, err := s.App.DB.ListSSHKeysForUser(p.User.ID)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ssh_keys": keys, "count": len(keys)})
}

func (s *Server) handleCreateSSHKey(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	var body struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 80 {
		WriteError(w, http.StatusBadRequest, "invalid_request", "name must be between 1 and 80 characters")
		return
	}
	pub, fp, err := sshkeys.Parse(body.PublicKey)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	key := &models.SSHKey{
		OwnerID:     p.User.ID,
		Name:        name,
		PublicKey:   pub,
		Fingerprint: fp,
	}
	if err := s.App.DB.CreateSSHKey(key); err != nil {
		WriteError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	s.App.Activity.Record(p.Username(), "Add SSH key", name, fp, nil)
	WriteJSON(w, http.StatusCreated, key)
}

func (s *Server) handleDeleteSSHKey(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid ssh key id")
		return
	}
	err = s.App.DB.DeleteSSHKeyForUser(p.User.ID, id)
	s.App.Activity.Record(p.Username(), "Delete SSH key", strconv.FormatInt(id, 10), "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	var (
		list []models.APIToken
		err  error
	)
	if p.CanAdmin() && r.URL.Query().Get("all") == "true" {
		list, err = s.App.DB.ListAllAPITokens()
	} else {
		list, err = s.App.DB.ListAPITokensForUser(p.User.ID)
	}
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"tokens": list, "count": len(list)})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	var body struct {
		Name        string `json:"name"`
		Scope       string `json:"scope"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var ttl time.Duration
	if body.ExpiresDays > 0 {
		ttl = time.Duration(body.ExpiresDays) * 24 * time.Hour
	}
	raw, tok, err := s.App.Auth.CreateAPIToken(p.User.ID, body.Name, body.Scope, ttl)
	s.App.Activity.Record(p.Username(), "Create API token", body.Name, body.Scope, err)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"token":     tok,
		"plaintext": raw,
	})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid token id")
		return
	}
	var deleted bool
	if p.CanAdmin() {
		deleted, err = s.App.DB.DeleteAPIToken(id)
	} else {
		deleted, err = s.App.DB.DeleteAPITokenForUser(p.User.ID, id)
	}
	s.App.Activity.Record(p.Username(), "Revoke API token", strconv.FormatInt(id, 10), "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if !deleted {
		WriteError(w, http.StatusNotFound, "not_found", "API token not found")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
