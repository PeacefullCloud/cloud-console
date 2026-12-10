package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPIMCPBypassCookieAndCSRF(t *testing.T) {
	s := newTestServer(t)

	calledAPI := false
	calledMCP := false
	s.API = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledAPI = true
		w.WriteHeader(http.StatusOK)
	})
	s.MCP = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledMCP = true
		w.WriteHeader(http.StatusOK)
	})

	handler := s.Handler(http.NotFoundHandler())

	// POST /api/v1/instances without session cookie or CSRF token must reach API handler directly.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/instances", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !calledAPI || rec.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/* to bypass web auth/CSRF, called=%v status=%d", calledAPI, rec.Code)
	}

	// POST /mcp without session cookie or CSRF token must reach MCP handler directly.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !calledMCP || rec.Code != http.StatusOK {
		t.Fatalf("expected /mcp to bypass web auth/CSRF, called=%v status=%d", calledMCP, rec.Code)
	}
}
