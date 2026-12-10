package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/peaceful/cloud-console/internal/models"
)

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	inst := strings.TrimSpace(r.URL.Query().Get("instance"))
	if inst != "" {
		if !s.checkInstanceAccess(w, p, inst) {
			return
		}
		list, err := s.Snapshots.List(inst)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"snapshots": list, "count": len(list)})
		return
	}

	list, err := s.Snapshots.All(p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"snapshots": list, "count": len(list)})
}

func (s *Server) handleListInstanceSnapshots(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}
	list, err := s.Snapshots.List(name)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "snapshots": list, "count": len(list)})
}

func (s *Server) handleCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Name string `json:"name"`
		Note string `json:"note"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	err := s.Snapshots.Create(r.Context(), name, body.Name, body.Note, p.Username())
	s.App.Activity.Record(p.Username(), "Create snapshot", name, body.Name, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"instance": name,
		"snapshot": body.Name,
		"note":     body.Note,
	})
}

func (s *Server) handleRestoreSnapshot(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	snap := r.PathValue("snapshot")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	err := s.Snapshots.Restore(r.Context(), name, snap)
	s.App.Activity.Record(p.Username(), "Restore snapshot", name, snap, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "restored": snap})
}

func (s *Server) handleDeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	snap := r.PathValue("snapshot")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	err := s.Snapshots.Delete(r.Context(), name, snap)
	s.App.Activity.Record(p.Username(), "Delete snapshot", name, snap, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "deleted": snap})
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	inst := strings.TrimSpace(r.URL.Query().Get("instance"))
	if inst != "" {
		if !s.checkInstanceAccess(w, p, inst) {
			return
		}
		list, err := s.Backups.List(r.Context(), inst)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"backups": list, "count": len(list)})
		return
	}

	list, err := s.Backups.All(r.Context(), p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"backups": list, "count": len(list)})
}

func (s *Server) handleListInstanceBackups(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}
	list, err := s.Backups.List(r.Context(), name)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "backups": list, "count": len(list)})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Name     string `json:"name"`
		ExportS3 bool   `json:"export_s3"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	job, err := s.Backups.EnqueueCreate(p.Username(), name, body.Name, body.ExportS3)
	s.App.Activity.Record(p.Username(), "Create backup", name, body.Name, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	backup := r.PathValue("backup")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		TargetInstance string `json:"target_instance"`
		FailIfExists   bool   `json:"fail_if_exists"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}

	var (
		job *models.Job
		err error
	)
	target := strings.TrimSpace(body.TargetInstance)
	if target != "" && target != name {
		job, err = s.Backups.EnqueueRestoreTo(p.Username(), name, backup, target, body.FailIfExists)
	} else {
		job, err = s.Backups.EnqueueRestore(p.Username(), name, backup)
	}
	s.App.Activity.Record(p.Username(), "Restore backup", name, backup, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	backup := r.PathValue("backup")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	job, err := s.Backups.EnqueueDelete(p.Username(), name, backup)
	s.App.Activity.Record(p.Username(), "Delete backup", name, backup, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleListBackupDestinations(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	dests, err := s.App.DB.ListBackupDestinationsScoped(p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	out := RedactBackupDestinations(dests)
	WriteJSON(w, http.StatusOK, map[string]any{"destinations": out, "count": len(out)})
}

func (s *Server) handleCheckBackupDestination(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid destination id")
		return
	}
	dest, err := s.App.DB.GetBackupDestination(id)
	if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
		WriteError(w, http.StatusNotFound, "not_found", "backup destination not found")
		return
	}

	job, err := s.Backups.EnqueueResticCheck(p.Username(), id)
	s.App.Activity.Record(p.Username(), "Check backup destination", dest.Name, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handlePruneBackupDestination(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid destination id")
		return
	}
	dest, err := s.App.DB.GetBackupDestination(id)
	if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
		WriteError(w, http.StatusNotFound, "not_found", "backup destination not found")
		return
	}

	var body struct {
		Instance string `json:"instance"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	inst := strings.TrimSpace(body.Instance)
	if inst != "" && !s.checkInstanceAccess(w, p, inst) {
		return
	}

	job, err := s.Backups.EnqueueResticPrune(p.Username(), id, inst)
	s.App.Activity.Record(p.Username(), "Prune backup destination", dest.Name, inst, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleRestoreResticSnapshot(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid restic snapshot id")
		return
	}
	snap, err := s.App.DB.GetResticSnapshot(id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "not_found", "restic snapshot not found")
		return
	}
	dest, derr := s.App.DB.GetBackupDestination(snap.DestinationID)
	if derr != nil || !p.Scope.CanAccessOwner(dest.UserID) {
		WriteError(w, http.StatusNotFound, "not_found", "restic snapshot not found")
		return
	}

	var body struct {
		TargetInstance string `json:"target_instance"`
		FailIfExists   bool   `json:"fail_if_exists"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	target := strings.TrimSpace(body.TargetInstance)
	if target == "" {
		target = snap.InstanceName
	}

	job, err := s.Backups.EnqueueResticRestoreOpts(p.Username(), id, target, body.FailIfExists)
	s.App.Activity.Record(p.Username(), "Restore restic snapshot", target, snap.SnapshotID, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleDeleteResticSnapshot(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid restic snapshot id")
		return
	}
	snap, err := s.App.DB.GetResticSnapshot(id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "not_found", "restic snapshot not found")
		return
	}
	dest, derr := s.App.DB.GetBackupDestination(snap.DestinationID)
	if derr != nil || !p.Scope.CanAccessOwner(dest.UserID) {
		WriteError(w, http.StatusNotFound, "not_found", "restic snapshot not found")
		return
	}

	job, err := s.Backups.EnqueueResticDelete(p.Username(), id)
	s.App.Activity.Record(p.Username(), "Delete restic snapshot", snap.InstanceName, snap.SnapshotID, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleListResticSnapshots(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	inst := strings.TrimSpace(r.URL.Query().Get("instance"))
	if inst != "" {
		if !s.checkInstanceAccess(w, p, inst) {
			return
		}
		list, err := s.App.DB.ListResticSnapshotsForInstance(inst)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"snapshots": list, "count": len(list)})
		return
	}

	list, err := s.App.DB.ListAllResticSnapshotsScoped(p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"snapshots": list, "count": len(list)})
}

func (s *Server) handleCreateResticBackup(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		DestinationID int64  `json:"destination_id"`
		Name          string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if body.DestinationID <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_request", "destination_id is required")
		return
	}
	dest, err := s.App.DB.GetBackupDestination(body.DestinationID)
	if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
		WriteError(w, http.StatusNotFound, "not_found", "backup destination not found")
		return
	}

	job, err := s.Backups.EnqueueResticBackup(p.Username(), name, body.DestinationID, body.Name)
	s.App.Activity.Record(p.Username(), "Create restic backup", name, dest.Name, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}
