package api

import (
	"net/http"
	"strings"

	"github.com/peaceful/cloud-console/internal/incus"
	"github.com/peaceful/cloud-console/internal/instances"
)

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	host, err := s.Monitoring.HostStats()
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "host_error", err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"version":       s.Version,
		"server_name":   host.ServerName,
		"incus_version": host.Version,
		"driver":        host.Driver,
		"cpu_total":     host.CPUTotal,
		"memory_total":  host.MemoryTotal,
		"memory_used":   host.MemoryUsed,
		"storage_name":  host.StorageName,
		"storage_used":  host.StorageUsed,
		"storage_total": host.StorageTotal,
		"pools":         host.Pools,
		"uptime_sec":    int64(host.Uptime.Seconds()),
		"caddy_enabled": s.Domains.CaddyEnabled(),
		"s3_configured": s.Backups.S3Configured(),
	})
}

func (s *Server) handleImages(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"images": incus.DefaultCatalog(),
	})
}

func (s *Server) handleListInstances(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	list, err := s.Instances.List(r.Context(), p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	list = FilterInstances(list, r.URL.Query().Get("q"), r.URL.Query().Get("status"))

	WriteJSON(w, http.StatusOK, map[string]any{
		"instances": list,
		"count":     len(list),
	})
}

func (s *Server) handleGetInstance(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	inst, err := s.Instances.Get(r.Context(), name)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, inst)
}

type createInstanceReq struct {
	Name                    string `json:"name"`
	ImageID                 string `json:"image_id"`
	Kind                    string `json:"kind"`
	CPU                     int    `json:"cpu"`
	MemoryMB                int    `json:"memory_mb"`
	DiskGB                  int    `json:"disk_gb"`
	StoragePool             string `json:"storage_pool"`
	Domain                  string `json:"domain"`
	Notes                   string `json:"notes"`
	RootPassword            string `json:"root_password"`
	SSHKey                  string `json:"ssh_key"`
	LaunchScript            string `json:"launch_script"`
	SkipDefaultLaunchScript bool   `json:"skip_default_launch_script"`
}

func (s *Server) handleCreateInstance(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}

	var body createInstanceReq
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	req := instances.CreateRequest{
		Name:                    body.Name,
		ImageID:                 body.ImageID,
		Kind:                    body.Kind,
		CPU:                     body.CPU,
		MemoryMB:                body.MemoryMB,
		DiskGB:                  body.DiskGB,
		StoragePool:             body.StoragePool,
		Domain:                  body.Domain,
		Notes:                   body.Notes,
		RootPassword:            body.RootPassword,
		SSHKey:                  body.SSHKey,
		LaunchScript:            body.LaunchScript,
		SkipDefaultLaunchScript: body.SkipDefaultLaunchScript,
		OwnerID:                 p.User.ID,
		OwnerName:               p.User.Username,
	}
	ApplyCreateDefaults(&req)

	job, err := s.Instances.EnqueueCreate(p.Username(), req)
	s.App.Activity.Record(p.Username(), "Create instance", req.Name, req.ImageID, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{
		"job": job,
	})
}

func (s *Server) handleDeleteInstance(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	err := s.Instances.Delete(r.Context(), name)
	s.App.Activity.Record(p.Username(), "Delete instance", name, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": name})
}

func (s *Server) handleInstanceAction(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	action := strings.ToLower(strings.TrimSpace(body.Action))
	var err error
	switch action {
	case "start":
		err = s.Instances.Start(r.Context(), name)
	case "stop":
		err = s.Instances.Stop(r.Context(), name)
	case "force_stop":
		err = s.Instances.ForceStop(r.Context(), name)
	case "restart":
		err = s.Instances.Restart(r.Context(), name)
	default:
		WriteError(w, http.StatusBadRequest, "invalid_action", "action must be one of: start, stop, force_stop, restart")
		return
	}

	s.App.Activity.Record(p.Username(), "Instance "+action, name, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "action": action, "status": "ok"})
}

func (s *Server) handleInstanceLimits(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		CPU      *int `json:"cpu"`
		MemoryMB *int `json:"memory_mb"`
		DiskGB   *int `json:"disk_gb"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	lim := instances.Limits{
		CPU:      body.CPU,
		MemoryMB: body.MemoryMB,
		DiskGB:   body.DiskGB,
	}
	err := s.Instances.UpdateLimits(r.Context(), name, lim)
	s.App.Activity.Record(p.Username(), "Update limits", name, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "status": "ok"})
}

func (s *Server) handleInstanceRename(w http.ResponseWriter, r *http.Request) {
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
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	err := s.Instances.Rename(r.Context(), name, body.Name)
	s.App.Activity.Record(p.Username(), "Rename instance", name, body.Name, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"old_name": name, "name": body.Name})
}

func (s *Server) handleInstanceNotes(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Notes string `json:"notes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	meta, err := s.App.DB.GetInstanceMeta(name)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	meta.Notes = body.Notes
	err = s.App.DB.SaveInstanceMeta(meta)
	s.App.Activity.Record(p.Username(), "Update notes", name, "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "notes": body.Notes})
}

func (s *Server) handleInstanceRebuild(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		ImageID string `json:"image_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(body.ImageID) == "" {
		WriteError(w, http.StatusBadRequest, "invalid_request", "image_id is required")
		return
	}

	job, err := s.Instances.EnqueueRebuild(p.Username(), name, strings.TrimSpace(body.ImageID))
	s.App.Activity.Record(p.Username(), "Rebuild instance", name, body.ImageID, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func (s *Server) handleInstanceMetrics(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	window := ParseMetricsWindow(r.URL.Query().Get("window"))
	samples, err := s.Monitoring.History(name, window)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"instance": name,
		"window":   window.String(),
		"samples":  samples,
		"count":    len(samples),
	})
}
