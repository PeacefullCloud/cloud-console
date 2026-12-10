package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/peaceful/cloud-console/internal/auth"
)

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	me := userFrom(r)
	if me == nil {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	scope := strings.TrimSpace(r.FormValue("scope"))
	ttlDays := atoiDefault(r.FormValue("expires_days"), 0)
	var ttl time.Duration
	if ttlDays > 0 {
		if ttlDays > 3650 {
			ttlDays = 3650
		}
		ttl = time.Duration(ttlDays) * 24 * time.Hour
	}

	raw, tok, err := s.App.Auth.CreateAPIToken(me.ID, name, scope, ttl)
	s.App.Activity.Record(me.Username, "Create API token", name, scope, err)

	if isHTMX(r) {
		data := settingsData{
			baseData: s.newBase(w, r, "settings", "Settings"),
			Tab:      "security",
			BaseURL:  strings.TrimRight(s.App.Cfg.BaseURL, "/"),
		}
		data.APITokens, _ = s.App.DB.ListAPITokensForUser(me.ID)
		if err != nil {
			data.Error = friendlyError(err)
		} else {
			data.NewAPIToken = raw
			data.Notice = "API token \"" + tok.Name + "\" created. Copy it now — it will not be shown again."
		}
		if rerr := s.Renderer.RenderPartial(w, "settings", "api_tokens_response", data); rerr != nil {
			s.log.Error("render api tokens card", "err", rerr)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	if err != nil {
		s.setFlash(w, "err", err.Error())
		http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
		return
	}

	data := s.buildSettingsData(w, r, nil)
	if data == nil {
		return
	}
	data.Tab = "security"
	data.NewAPIToken = raw
	data.Notice = "API token \"" + tok.Name + "\" created. Copy it now — it will not be shown again."
	s.render(w, r, "settings", http.StatusOK, *data)
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	me := userFrom(r)
	if me == nil {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.finish(w, r, "/settings?tab=security", auth.ErrInvalidAPIToken, "")
		return
	}

	var deleted bool
	if auth.CanAdmin(me.Role) {
		deleted, err = s.App.DB.DeleteAPIToken(id)
	} else {
		deleted, err = s.App.DB.DeleteAPITokenForUser(me.ID, id)
	}
	s.App.Activity.Record(me.Username, "Revoke API token", strconv.FormatInt(id, 10), "", err)

	if isHTMX(r) {
		data := settingsData{
			baseData: s.newBase(w, r, "settings", "Settings"),
			Tab:      "security",
			BaseURL:  strings.TrimRight(s.App.Cfg.BaseURL, "/"),
		}
		data.APITokens, _ = s.App.DB.ListAPITokensForUser(me.ID)
		if err != nil {
			data.Error = friendlyError(err)
		} else if !deleted {
			data.Error = "API token not found."
		} else {
			data.Notice = "API token revoked."
		}
		if rerr := s.Renderer.RenderPartial(w, "settings", "api_tokens_response", data); rerr != nil {
			s.log.Error("render api tokens card", "err", rerr)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	if err != nil {
		s.setFlash(w, "err", err.Error())
	} else if !deleted {
		s.setFlash(w, "err", "API token not found.")
	} else {
		s.setFlash(w, "ok", "API token revoked.")
	}
	http.Redirect(w, r, "/settings?tab=security", http.StatusSeeOther)
}
