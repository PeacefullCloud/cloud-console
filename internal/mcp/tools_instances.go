package mcp

import (
	"context"
	"fmt"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/api"
	"github.com/peaceful/cloud-console/internal/incus"
	"github.com/peaceful/cloud-console/internal/instances"
)

type emptyInput struct{}

type listInstancesInput struct {
	Query  string `json:"query,omitempty" jsonschema:"Optional substring filter on instance name, image, IP, or primary domain"`
	Status string `json:"status,omitempty" jsonschema:"Optional status filter: Running or Stopped"`
}

type instanceNameInput struct {
	Name string `json:"name" jsonschema:"Instance name"`
}

type launchInstanceInput struct {
	Name                    string `json:"name" jsonschema:"DNS-safe instance name (lowercase letters, digits, hyphens)"`
	ImageID                 string `json:"image_id" jsonschema:"Image ID from list_images (e.g. ubuntu-24.04, debian-13, alpine-3.21)"`
	Kind                    string `json:"kind,omitempty" jsonschema:"Instance kind: container (default) or virtual-machine"`
	CPU                     int    `json:"cpu,omitempty" jsonschema:"Number of vCPUs (default 1)"`
	MemoryMB                int    `json:"memory_mb,omitempty" jsonschema:"Memory in MB (default 1024)"`
	DiskGB                  int    `json:"disk_gb,omitempty" jsonschema:"Root disk size in GB (default 10)"`
	StoragePool             string `json:"storage_pool,omitempty" jsonschema:"Optional storage pool name"`
	Domain                  string `json:"domain,omitempty" jsonschema:"Optional primary hostname to attach via Caddy"`
	Notes                   string `json:"notes,omitempty" jsonschema:"Optional notes"`
	RootPassword            string `json:"root_password,omitempty" jsonschema:"Root password for SSH access (provide root_password or ssh_key)"`
	SSHKey                  string `json:"ssh_key,omitempty" jsonschema:"SSH public key for root access (provide root_password or ssh_key)"`
	LaunchScript            string `json:"launch_script,omitempty" jsonschema:"Optional first-boot shell script or #cloud-config"`
	SkipDefaultLaunchScript bool   `json:"skip_default_launch_script,omitempty" jsonschema:"Skip the workspace default launch script"`
}

type instanceActionInput struct {
	Name   string `json:"name" jsonschema:"Instance name"`
	Action string `json:"action" jsonschema:"Action to perform: start, stop, force_stop, or restart"`
}

type updateLimitsInput struct {
	Name     string `json:"name" jsonschema:"Instance name"`
	CPU      *int   `json:"cpu,omitempty" jsonschema:"New vCPU count"`
	MemoryMB *int   `json:"memory_mb,omitempty" jsonschema:"New memory limit in MB"`
	DiskGB   *int   `json:"disk_gb,omitempty" jsonschema:"New root disk size in GB"`
}

type instanceMetricsInput struct {
	Name   string `json:"name" jsonschema:"Instance name"`
	Window string `json:"window,omitempty" jsonschema:"Time window: hour (default), six, day, week, or month"`
}

func (s *Server) registerInstanceTools() {
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "get_host_summary",
		Description: "Get host server resources (CPU, memory, storage pools, Incus version, Caddy/S3 status) and instance counts.",
		Annotations: readOnlyAnnotations("Get Host Summary"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ emptyInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		host, err := s.Monitoring.HostStats()
		if err != nil {
			return nil, nil, err
		}
		list, _ := s.Instances.List(ctx, p.Scope)
		running, stopped := instances.CountByStatus(list)
		return jsonResult(map[string]any{
			"version":          s.Version,
			"server_name":      host.ServerName,
			"incus_version":    host.Version,
			"driver":           host.Driver,
			"cpu_total":        host.CPUTotal,
			"memory_total":     host.MemoryTotal,
			"memory_used":      host.MemoryUsed,
			"storage_name":     host.StorageName,
			"storage_used":     host.StorageUsed,
			"storage_total":    host.StorageTotal,
			"pools":            host.Pools,
			"uptime_sec":       int64(host.Uptime.Seconds()),
			"caddy_enabled":    s.Domains.CaddyEnabled(),
			"s3_configured":    s.Backups.S3Configured(),
			"instances_total":  len(list),
			"instances_running": running,
			"instances_stopped": stopped,
		})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_images",
		Description: "List available OS and application images that can be passed as image_id to launch_instance.",
		Annotations: readOnlyAnnotations("List Images"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ emptyInput) (*sdkmcp.CallToolResult, any, error) {
		if _, err := requirePrincipal(ctx); err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"images": incus.DefaultCatalog()})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_instances",
		Description: "List Incus instances visible to the current user, with optional search query and status filter.",
		Annotations: readOnlyAnnotations("List Instances"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in listInstancesInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		list, err := s.Instances.List(ctx, p.Scope)
		if err != nil {
			return nil, nil, err
		}
		list = api.FilterInstances(list, in.Query, in.Status)
		return jsonResult(map[string]any{"instances": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "get_instance",
		Description: "Get full details for a single instance including IP addresses, limits, domains, dedicated IPs, and live usage.",
		Annotations: readOnlyAnnotations("Get Instance"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in instanceNameInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		inst, err := s.Instances.Get(ctx, in.Name)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(inst)
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "launch_instance",
		Description: "Launch a new Incus container or virtual machine asynchronously. Returns a background job ID that can be polled with get_job.",
		Annotations: writeAnnotations("Launch Instance", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in launchInstanceInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		req := instances.CreateRequest{
			Name:                    in.Name,
			ImageID:                 in.ImageID,
			Kind:                    in.Kind,
			CPU:                     in.CPU,
			MemoryMB:                in.MemoryMB,
			DiskGB:                  in.DiskGB,
			StoragePool:             in.StoragePool,
			Domain:                  in.Domain,
			Notes:                   in.Notes,
			RootPassword:            in.RootPassword,
			SSHKey:                  in.SSHKey,
			LaunchScript:            in.LaunchScript,
			SkipDefaultLaunchScript: in.SkipDefaultLaunchScript,
			OwnerID:                 p.User.ID,
			OwnerName:               p.User.Username,
		}
		api.ApplyCreateDefaults(&req)
		job, err := s.Instances.EnqueueCreate(p.Username(), req)
		s.App.Activity.Record(p.Username(), "Create instance", req.Name, req.ImageID, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "instance_action",
		Description: "Change an instance's power state: start, stop, force_stop, or restart.",
		Annotations: writeAnnotations("Instance Power Action", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in instanceActionInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		action := strings.ToLower(strings.TrimSpace(in.Action))
		switch action {
		case "start":
			err = s.Instances.Start(ctx, in.Name)
		case "stop":
			err = s.Instances.Stop(ctx, in.Name)
		case "force_stop":
			err = s.Instances.ForceStop(ctx, in.Name)
		case "restart":
			err = s.Instances.Restart(ctx, in.Name)
		default:
			return nil, nil, fmt.Errorf("invalid action %q (must be start, stop, force_stop, or restart)", in.Action)
		}
		s.App.Activity.Record(p.Username(), "Instance "+action, in.Name, "", err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Name, "action": action, "status": "ok"})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "update_instance_limits",
		Description: "Update CPU, memory (MB), and/or root disk (GB) limits on an instance.",
		Annotations: writeAnnotations("Update Instance Limits", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in updateLimitsInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		err = s.Instances.UpdateLimits(ctx, in.Name, instances.Limits{
			CPU:      in.CPU,
			MemoryMB: in.MemoryMB,
			DiskGB:   in.DiskGB,
		})
		s.App.Activity.Record(p.Username(), "Update limits", in.Name, "", err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Name, "status": "ok"})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "delete_instance",
		Description: "Permanently delete an Incus instance and its attached routing/port-forward rules.",
		Annotations: writeAnnotations("Delete Instance", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in instanceNameInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		err = s.Instances.Delete(ctx, in.Name)
		s.App.Activity.Record(p.Username(), "Delete instance", in.Name, "", err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"deleted": in.Name})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "get_instance_metrics",
		Description: "Get sampled CPU, memory, disk, and network metrics history for an instance.",
		Annotations: readOnlyAnnotations("Get Instance Metrics"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in instanceMetricsInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		w := api.ParseMetricsWindow(in.Window)
		samples, err := s.Monitoring.History(in.Name, w)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Name, "window": w.String(), "samples": samples, "count": len(samples)})
	})

	type rebuildInstanceInput struct {
		Name    string `json:"name" jsonschema:"Instance name to rebuild"`
		ImageID string `json:"image_id" jsonschema:"Image ID from list_images to reinstall"`
	}
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "rebuild_instance",
		Description: "Rebuild an instance from a fresh image asynchronously (replaces its root filesystem). Returns a job ID.",
		Annotations: writeAnnotations("Rebuild Instance", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in rebuildInstanceInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Name); err != nil {
			return nil, nil, err
		}
		job, err := s.Instances.EnqueueRebuild(p.Username(), in.Name, strings.TrimSpace(in.ImageID))
		s.App.Activity.Record(p.Username(), "Rebuild instance", in.Name, in.ImageID, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})
}
