package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/models"
)

func TestRenderLaunchScriptAndPortForwards(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	renderer, err := NewRenderer(os.DirFS("../.."), true, log)
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	admin := &models.User{ID: 1, Username: "admin", Role: "admin"}

	// 1. Launch script page
	rec := httptest.NewRecorder()
	if err := renderer.Render(rec, http.StatusOK, "launch_script", launchScriptData{
		baseData: baseData{Title: "Default launch script", Nav: "launch-script", User: admin, CSRF: "tok"},
		Config: instances.DefaultLaunchScript{
			Enabled:      true,
			Scope:        instances.LaunchScopeAll,
			RunOnRebuild: true,
			Script:       "#!/bin/sh\necho hi",
		},
	}); err != nil {
		t.Fatalf("render launch_script: %v", err)
	}
	if !strings.Contains(rec.Body.String(), "Default launch script") || !strings.Contains(rec.Body.String(), "echo hi") {
		t.Fatalf("launch_script output missing expected content")
	}

	// 2. Networking page with port forwards and occupied ports
	rec = httptest.NewRecorder()
	if err := renderer.Render(rec, http.StatusOK, "networking", networkingData{
		baseData: baseData{Title: "Networking", Nav: "networking", User: admin, CSRF: "tok"},
		PublicIP: "94.130.137.116",
		Instances: []instances.Instance{
			{Name: "ishan-sftp-litellm", IP: "10.10.0.186", Status: "Running"},
		},
		PortForwards: []portForwardView{
			{
				ID:           "net:tcp:2121",
				Source:       "incus",
				ListenIP:     "94.130.137.116",
				Protocol:     "TCP",
				ListenPort:   "2121",
				TargetPort:   "2121",
				TargetIP:     "10.10.0.186",
				InstanceName: "ishan-sftp-litellm",
				Description:  "FTPS control",
			},
			{
				ID:           "net:tcp:50000-50019",
				Source:       "incus",
				ListenIP:     "94.130.137.116",
				Protocol:     "TCP",
				ListenPort:   "50000-50019",
				TargetPort:   "50000-50019",
				TargetIP:     "10.10.0.186",
				InstanceName: "ishan-sftp-litellm",
				Description:  "FTPS passive",
			},
		},
		OccupiedPorts: []instances.OccupiedPort{
			{Protocol: "tcp", Port: "22", Source: "host", Detail: "sshd"},
		},
	}); err != nil {
		t.Fatalf("render networking: %v", err)
	}
	html := rec.Body.String()
	for _, want := range []string{"Port forwarding", "50000-50019", "FTPS control", "Occupied", "sshd"} {
		if !strings.Contains(html, want) {
			t.Errorf("networking output missing %q", want)
		}
	}

	// 3. Create page shows default launch script checkbox when enabled
	rec = httptest.NewRecorder()
	if err := renderer.Render(rec, http.StatusOK, "create", createData{
		baseData: baseData{Title: "Create", Nav: "instances", User: admin, CSRF: "tok"},
		DefaultLaunchScript: instances.DefaultLaunchScript{
			Enabled: true,
			Scope:   instances.LaunchScopeAll,
			Script:  "#!/bin/sh\necho setup",
		},
	}); err != nil {
		t.Fatalf("render create: %v", err)
	}
	if !strings.Contains(rec.Body.String(), "use_default_launch_script") {
		t.Errorf("create output missing default launch script opt-out checkbox")
	}
}
