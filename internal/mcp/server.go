// Package mcp exposes the Peaceful Cloud Console as a Model Context Protocol
// (MCP) server over Streamable HTTP (/mcp) using the official Go MCP SDK.
//
// Every request is authenticated with the same per-user Bearer API token used
// by /api/v1/*, inheriting the user's RBAC role, tenant Scope, and token
// read/write permission.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/api"
	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/core"
	"github.com/peaceful/cloud-console/internal/domains"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/monitoring"
	"github.com/peaceful/cloud-console/internal/snapshots"
)

// Deps bundles the services exposed through MCP tools.
type Deps struct {
	App        *core.App
	Instances  *instances.Service
	Domains    *domains.Service
	Snapshots  *snapshots.Service
	Backups    *backups.Service
	Monitoring *monitoring.Service
	Version    string
}

// Server wraps the MCP SDK server and its Streamable HTTP handler.
type Server struct {
	Deps
	mcpServer *sdkmcp.Server
	http      http.Handler
}

// New constructs the MCP server, registers all tools, and prepares the
// Bearer-authenticated Streamable HTTP handler.
func New(deps Deps) *Server {
	ver := deps.Version
	if ver == "" {
		ver = "0.1.0"
	}

	s := &Server{
		Deps: deps,
		mcpServer: sdkmcp.NewServer(&sdkmcp.Implementation{
			Name:    "peaceful-cloud-console",
			Version: ver,
		}, &sdkmcp.ServerOptions{
			Instructions: "Peaceful Cloud Console MCP server for managing Incus instances, domains, port forwards, dedicated IPs, snapshots, backups, jobs, and user security.",
		}),
	}

	s.registerInstanceTools()
	s.registerNetworkTools()
	s.registerBackupTools()
	s.registerAdminTools()

	// DisableLocalhostProtection is set because the console commonly runs behind
	// Caddy on localhost with a public Host header; every /mcp request is gated
	// by BearerAuth so unauthenticated cross-origin / DNS-rebinding calls are
	// rejected with 401 before reaching the MCP transport.
	streamHandler := sdkmcp.NewStreamableHTTPHandler(
		func(_ *http.Request) *sdkmcp.Server { return s.mcpServer },
		&sdkmcp.StreamableHTTPOptions{
			Logger:                     deps.App.Log,
			SessionTimeout:             30 * time.Minute,
			DisableLocalhostProtection: true,
		},
	)

	s.http = api.BearerAuth(deps.App.Auth, streamHandler)
	return s
}

// Handler returns the Bearer-authenticated HTTP handler for /mcp.
func (s *Server) Handler() http.Handler {
	return s.http
}

// MCPServer returns the underlying SDK server (useful for in-memory tests).
func (s *Server) MCPServer() *sdkmcp.Server {
	return s.mcpServer
}

func boolPtr(b bool) *bool { return &b }

func readOnlyAnnotations(title string) *sdkmcp.ToolAnnotations {
	return &sdkmcp.ToolAnnotations{
		Title:          title,
		ReadOnlyHint:   true,
		IdempotentHint: true,
		OpenWorldHint:  boolPtr(false),
	}
}

func writeAnnotations(title string, destructive bool) *sdkmcp.ToolAnnotations {
	return &sdkmcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    false,
		DestructiveHint: boolPtr(destructive),
		OpenWorldHint:   boolPtr(false),
	}
}

func requirePrincipal(ctx context.Context) (api.Principal, error) {
	p, ok := api.PrincipalFromContext(ctx)
	if !ok {
		return api.Principal{}, errors.New("unauthenticated request")
	}
	return p, nil
}

func requireWritePrincipal(ctx context.Context) (api.Principal, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return p, err
	}
	if !p.CanWrite() {
		return p, errors.New("permission denied: write token scope and operator/admin role required")
	}
	return p, nil
}

func requireAdminPrincipal(ctx context.Context) (api.Principal, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return p, err
	}
	if !p.CanAdmin() {
		return p, errors.New("permission denied: administrator role required")
	}
	return p, nil
}

func requireAdminWritePrincipal(ctx context.Context) (api.Principal, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return p, err
	}
	if !p.CanAdminWrite() {
		return p, errors.New("permission denied: administrator role and write token scope required")
	}
	return p, nil
}

func (s *Server) checkInstanceAccess(p api.Principal, name string) error {
	if !api.CheckInstanceAccess(s.App.DB, p.Scope, name) {
		return fmt.Errorf("instance %q not found", name)
	}
	return nil
}

// jsonResult encodes v into a compact JSON TextContent tool result.
func jsonResult(v any) (*sdkmcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal tool result: %w", err)
	}
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: string(b)},
		},
	}, nil, nil
}
