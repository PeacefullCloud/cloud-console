package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/peaceful/cloud-console/internal/domains"
	"github.com/peaceful/cloud-console/internal/models"
)

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	list, err := s.Domains.List(r.Context(), p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"domains": list,
		"count":   len(list),
	})
}

func (s *Server) handleListInstanceDomains(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}
	list, err := s.Domains.ListForInstance(r.Context(), name)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"instance": name,
		"domains":  list,
		"count":    len(list),
	})
}

func (s *Server) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Domain string `json:"domain"`
		Port   int    `json:"port"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if body.Port == 0 {
		body.Port = 80
	}

	err := s.Domains.Add(r.Context(), name, body.Domain, body.Port)
	s.App.Activity.Record(p.Username(), "Add domain", name, body.Domain, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"instance": name,
		"domain":   strings.ToLower(strings.TrimSpace(body.Domain)),
		"port":     body.Port,
	})
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid domain id")
		return
	}

	dom, err := s.App.DB.GetDomain(id)
	if err != nil {
		WriteError(w, http.StatusNotFound, "not_found", domains.ErrNotFound.Error())
		return
	}
	if !s.checkInstanceAccess(w, p, dom.InstanceName) {
		return
	}

	err = s.Domains.Delete(r.Context(), id)
	s.App.Activity.Record(p.Username(), "Remove domain", dom.InstanceName, dom.Domain, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": id, "domain": dom.Domain})
}

func (s *Server) handleListPortForwards(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	instFilter := strings.TrimSpace(r.URL.Query().Get("instance"))
	if instFilter != "" && !s.checkInstanceAccess(w, p, instFilter) {
		return
	}

	raw := FilterPortForwards(r.Context(), s.Instances, s.App.DB, p.Scope, instFilter)

	WriteJSON(w, http.StatusOK, map[string]any{
		"port_forwards": raw,
		"count":         len(raw),
	})
}

func (s *Server) handleListInstancePortForwards(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}
	list := s.Instances.ListPortForwards(r.Context(), name)
	WriteJSON(w, http.StatusOK, map[string]any{
		"instance":      name,
		"port_forwards": list,
		"count":         len(list),
	})
}

func (s *Server) handleAddPortForward(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}

	var body struct {
		Protocol    string `json:"protocol"`
		ListenPort  string `json:"listen_port"`
		TargetPort  string `json:"target_port"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if body.Protocol == "" {
		body.Protocol = "tcp"
	}
	if body.TargetPort == "" {
		body.TargetPort = body.ListenPort
	}

	err := s.Instances.AddPortForward(r.Context(), name, body.Protocol, body.ListenPort, body.TargetPort, body.Description)
	s.App.Activity.Record(p.Username(), "Add port forward", name, body.Protocol+":"+body.ListenPort+"->"+body.TargetPort, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"instance":    name,
		"protocol":    body.Protocol,
		"listen_port": body.ListenPort,
		"target_port": body.TargetPort,
		"description": body.Description,
	})
}

func (s *Server) handleDeletePortForward(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireWrite(w, p) {
		return
	}
	name := r.PathValue("name")
	if !s.checkInstanceAccess(w, p, name) {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		WriteError(w, http.StatusBadRequest, "invalid_id", "port forward id is required")
		return
	}

	err := s.Instances.RemovePortForward(r.Context(), name, id)
	s.App.Activity.Record(p.Username(), "Remove port forward", name, id, err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"instance": name, "deleted": id})
}

func (s *Server) handleListDedicatedIPs(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if p.Scope.All() {
		list, err := s.Instances.ListDedicatedIPs()
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"dedicated_ips": list, "count": len(list)})
		return
	}

	byInst, err := s.App.DB.ListDedicatedIPsByInstanceScoped(p.Scope)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	var out []models.DedicatedIP
	for _, list := range byInst {
		out = append(out, list...)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"dedicated_ips": out, "count": len(out)})
}

func (s *Server) handleAssignDedicatedIP(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid dedicated IP id")
		return
	}
	var body struct {
		Instance string `json:"instance"`
	}
	if err := decodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ip, err := s.Instances.AssignDedicatedIP(r.Context(), id, strings.TrimSpace(body.Instance))
	s.App.Activity.Record(p.Username(), "Assign dedicated IP", body.Instance, strconv.FormatInt(id, 10), err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, ip)
}

func (s *Server) handleUnassignDedicatedIP(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	if !s.requireAdminWrite(w, p) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		WriteError(w, http.StatusBadRequest, "invalid_id", "invalid dedicated IP id")
		return
	}
	ip, err := s.Instances.UnassignDedicatedIP(r.Context(), id)
	s.App.Activity.Record(p.Username(), "Unassign dedicated IP", strconv.FormatInt(id, 10), "", err)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, ip)
}
