package mcp

import (
	"context"
	"fmt"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/api"
)

type listJobsInput struct {
	Status string `json:"status,omitempty" jsonschema:"Optional job status filter: failed, running, queued, or done"`
	Target string `json:"target,omitempty" jsonschema:"Optional target instance name filter"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum number of jobs to return (default 50, max 200)"`
}

type getJobInput struct {
	JobID string `json:"job_id" jsonschema:"Background job ID"`
}

type listActivityInput struct {
	Limit  int `json:"limit,omitempty" jsonschema:"Maximum number of activity entries (default 50, max 200)"`
	Offset int `json:"offset,omitempty" jsonschema:"Pagination offset"`
}

type listUsersInput struct {
	Role       string `json:"role,omitempty" jsonschema:"Optional role filter: admin, operator, or viewer"`
	Without2FA bool   `json:"without_2fa,omitempty" jsonschema:"When true, return only users who have NOT configured 2FA (TOTP)"`
}

func (s *Server) registerAdminTools() {
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_jobs",
		Description: "List background jobs (instance creation, backups, restores, rebuilds). Filter by status='failed' to inspect failed jobs.",
		Annotations: readOnlyAnnotations("List Jobs"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in listJobsInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		limit := in.Limit
		if limit > 200 {
			limit = 200
		}
		out, err := api.FilterJobs(s.App.DB, p.Scope, in.Status, in.Target, limit)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"jobs": out, "count": len(out)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "get_job",
		Description: "Get the current status, progress percentage, message, and error details of a background job.",
		Annotations: readOnlyAnnotations("Get Job"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in getJobInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		job, err := s.App.DB.GetJob(in.JobID)
		if err != nil || !p.Scope.CanAccessOwner(job.OwnerID) {
			return nil, nil, fmt.Errorf("job %q not found", in.JobID)
		}
		return jsonResult(job)
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_activity",
		Description: "List recent console audit log entries visible to the current user.",
		Annotations: readOnlyAnnotations("List Activity"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in listActivityInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 50
		}
		if limit > 200 {
			limit = 200
		}
		offset := in.Offset
		if offset < 0 {
			offset = 0
		}
		list, err := s.App.DB.ListActivityScoped(p.Scope, limit, offset)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"activity": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_users",
		Description: "List console users with their roles, auth methods, quotas, last login, and 2FA status (admin only). Set without_2fa=true to find users who have not configured 2FA.",
		Annotations: readOnlyAnnotations("List Users"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in listUsersInput) (*sdkmcp.CallToolResult, any, error) {
		if _, err := requireAdminPrincipal(ctx); err != nil {
			return nil, nil, err
		}
		totpFilter := ""
		if in.Without2FA {
			totpFilter = "false"
		}
		out, err := api.FilterUsers(s.App.DB, in.Role, totpFilter)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"users": out, "count": len(out)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "user_security_audit",
		Description: "Return a security summary of all console accounts: users without 2FA, users who have never logged in, role breakdown, and auth methods (admin only).",
		Annotations: readOnlyAnnotations("User Security Audit"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ emptyInput) (*sdkmcp.CallToolResult, any, error) {
		if _, err := requireAdminPrincipal(ctx); err != nil {
			return nil, nil, err
		}
		audit, err := api.BuildUserSecurityAudit(s.App.DB)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(audit)
	})
}
