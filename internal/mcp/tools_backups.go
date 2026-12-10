package mcp

import (
	"context"
	"fmt"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/api"
)

type createSnapshotInput struct {
	Instance string `json:"instance" jsonschema:"Instance name"`
	Name     string `json:"name" jsonschema:"Snapshot name"`
	Note     string `json:"note,omitempty" jsonschema:"Optional note describing the snapshot"`
}

type snapshotTargetInput struct {
	Instance string `json:"instance" jsonschema:"Instance name"`
	Snapshot string `json:"snapshot" jsonschema:"Snapshot name"`
}

type createBackupInput struct {
	Instance string `json:"instance" jsonschema:"Instance name"`
	Name     string `json:"name,omitempty" jsonschema:"Optional backup name (auto-generated if empty)"`
	ExportS3 bool   `json:"export_s3,omitempty" jsonschema:"Also export the archive to S3 if configured"`
}

type deleteBackupInput struct {
	Instance string `json:"instance" jsonschema:"Instance name"`
	Backup   string `json:"backup" jsonschema:"Backup name"`
}

type createResticBackupInput struct {
	Instance      string `json:"instance" jsonschema:"Instance name"`
	DestinationID int64  `json:"destination_id" jsonschema:"Backup destination ID from list_backup_destinations"`
	Name          string `json:"name,omitempty" jsonschema:"Optional backup label"`
}

func (s *Server) registerBackupTools() {
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_snapshots",
		Description: "List Incus snapshots across all visible instances or for a single instance.",
		Annotations: readOnlyAnnotations("List Snapshots"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in optionalInstanceInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		inst := strings.TrimSpace(in.Instance)
		if inst != "" {
			if err := s.checkInstanceAccess(p, inst); err != nil {
				return nil, nil, err
			}
			list, err := s.Snapshots.List(inst)
			if err != nil {
				return nil, nil, err
			}
			return jsonResult(map[string]any{"snapshots": list, "count": len(list)})
		}
		list, err := s.Snapshots.All(p.Scope)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"snapshots": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "create_snapshot",
		Description: "Create a fast local Incus snapshot of an instance.",
		Annotations: writeAnnotations("Create Snapshot", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in createSnapshotInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		err = s.Snapshots.Create(ctx, in.Instance, in.Name, in.Note, p.Username())
		s.App.Activity.Record(p.Username(), "Create snapshot", in.Instance, in.Name, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Instance, "snapshot": in.Name, "note": in.Note})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "restore_snapshot",
		Description: "Restore an instance to an earlier snapshot, overwriting its current filesystem state.",
		Annotations: writeAnnotations("Restore Snapshot", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in snapshotTargetInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		err = s.Snapshots.Restore(ctx, in.Instance, in.Snapshot)
		s.App.Activity.Record(p.Username(), "Restore snapshot", in.Instance, in.Snapshot, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Instance, "restored": in.Snapshot})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "delete_snapshot",
		Description: "Delete an Incus snapshot from an instance.",
		Annotations: writeAnnotations("Delete Snapshot", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in snapshotTargetInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		err = s.Snapshots.Delete(ctx, in.Instance, in.Snapshot)
		s.App.Activity.Record(p.Username(), "Delete snapshot", in.Instance, in.Snapshot, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Instance, "deleted": in.Snapshot})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_backups",
		Description: "List portable instance backups (local and S3), optionally filtered to a single instance.",
		Annotations: readOnlyAnnotations("List Backups"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in optionalInstanceInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		inst := strings.TrimSpace(in.Instance)
		if inst != "" {
			if err := s.checkInstanceAccess(p, inst); err != nil {
				return nil, nil, err
			}
			list, err := s.Backups.List(ctx, inst)
			if err != nil {
				return nil, nil, err
			}
			return jsonResult(map[string]any{"backups": list, "count": len(list)})
		}
		list, err := s.Backups.All(ctx, p.Scope)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"backups": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "create_backup",
		Description: "Enqueue a portable backup archive job for an instance (optionally exporting to S3).",
		Annotations: writeAnnotations("Create Backup", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in createBackupInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		job, err := s.Backups.EnqueueCreate(p.Username(), in.Instance, in.Name, in.ExportS3)
		s.App.Activity.Record(p.Username(), "Create backup", in.Instance, in.Name, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "delete_backup",
		Description: "Enqueue deletion of an instance backup archive.",
		Annotations: writeAnnotations("Delete Backup", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in deleteBackupInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		job, err := s.Backups.EnqueueDelete(p.Username(), in.Instance, in.Backup)
		s.App.Activity.Record(p.Username(), "Delete backup", in.Instance, in.Backup, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_backup_destinations",
		Description: "List configured off-site Restic backup destinations (credentials redacted).",
		Annotations: readOnlyAnnotations("List Backup Destinations"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ emptyInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		dests, err := s.App.DB.ListBackupDestinationsScoped(p.Scope)
		if err != nil {
			return nil, nil, err
		}
		out := api.RedactBackupDestinations(dests)
		return jsonResult(map[string]any{"destinations": out, "count": len(out)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_restic_snapshots",
		Description: "List off-site Restic backup snapshots across visible instances or for one instance.",
		Annotations: readOnlyAnnotations("List Restic Snapshots"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in optionalInstanceInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		inst := strings.TrimSpace(in.Instance)
		if inst != "" {
			if err := s.checkInstanceAccess(p, inst); err != nil {
				return nil, nil, err
			}
			list, err := s.App.DB.ListResticSnapshotsForInstance(inst)
			if err != nil {
				return nil, nil, err
			}
			return jsonResult(map[string]any{"snapshots": list, "count": len(list)})
		}
		list, err := s.App.DB.ListAllResticSnapshotsScoped(p.Scope)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"snapshots": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "create_restic_backup",
		Description: "Enqueue an off-site Restic backup job for an instance to a configured destination.",
		Annotations: writeAnnotations("Create Restic Backup", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in createResticBackupInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		dest, err := s.App.DB.GetBackupDestination(in.DestinationID)
		if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
			return nil, nil, fmt.Errorf("backup destination %d not found", in.DestinationID)
		}
		job, err := s.Backups.EnqueueResticBackup(p.Username(), in.Instance, in.DestinationID, in.Name)
		s.App.Activity.Record(p.Username(), "Create restic backup", in.Instance, dest.Name, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	type restoreResticInput struct {
		SnapshotID     int64  `json:"snapshot_id" jsonschema:"Restic snapshot row ID from list_restic_snapshots"`
		TargetInstance string `json:"target_instance,omitempty" jsonschema:"Optional target instance name (defaults to original instance)"`
		FailIfExists   bool   `json:"fail_if_exists,omitempty" jsonschema:"Fail instead of overwriting if target_instance already exists"`
	}
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "restore_restic_snapshot",
		Description: "Restore an off-site Restic backup snapshot asynchronously. Returns a job ID.",
		Annotations: writeAnnotations("Restore Restic Snapshot", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in restoreResticInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		snap, err := s.App.DB.GetResticSnapshot(in.SnapshotID)
		if err != nil {
			return nil, nil, fmt.Errorf("restic snapshot %d not found", in.SnapshotID)
		}
		dest, derr := s.App.DB.GetBackupDestination(snap.DestinationID)
		if derr != nil || !p.Scope.CanAccessOwner(dest.UserID) {
			return nil, nil, fmt.Errorf("restic snapshot %d not found", in.SnapshotID)
		}
		target := strings.TrimSpace(in.TargetInstance)
		if target == "" {
			target = snap.InstanceName
		}
		job, err := s.Backups.EnqueueResticRestoreOpts(p.Username(), in.SnapshotID, target, in.FailIfExists)
		s.App.Activity.Record(p.Username(), "Restore restic snapshot", target, snap.SnapshotID, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	type destIDInput struct {
		DestinationID int64  `json:"destination_id" jsonschema:"Backup destination ID from list_backup_destinations"`
		Instance      string `json:"instance,omitempty" jsonschema:"Optional instance name filter (for prune)"`
	}
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "check_backup_destination",
		Description: "Enqueue an asynchronous Restic repository health check on a backup destination.",
		Annotations: writeAnnotations("Check Backup Destination", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in destIDInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		dest, err := s.App.DB.GetBackupDestination(in.DestinationID)
		if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
			return nil, nil, fmt.Errorf("backup destination %d not found", in.DestinationID)
		}
		job, err := s.Backups.EnqueueResticCheck(p.Username(), in.DestinationID)
		s.App.Activity.Record(p.Username(), "Check backup destination", dest.Name, "", err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "prune_backup_destination",
		Description: "Enqueue an asynchronous Restic retention prune on a backup destination.",
		Annotations: writeAnnotations("Prune Backup Destination", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in destIDInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		dest, err := s.App.DB.GetBackupDestination(in.DestinationID)
		if err != nil || !p.Scope.CanAccessOwner(dest.UserID) {
			return nil, nil, fmt.Errorf("backup destination %d not found", in.DestinationID)
		}
		inst := strings.TrimSpace(in.Instance)
		if inst != "" {
			if err := s.checkInstanceAccess(p, inst); err != nil {
				return nil, nil, err
			}
		}
		job, err := s.Backups.EnqueueResticPrune(p.Username(), in.DestinationID, inst)
		s.App.Activity.Record(p.Username(), "Prune backup destination", dest.Name, inst, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"job": job})
	})
}
