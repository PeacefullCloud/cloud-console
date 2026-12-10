package mcp

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/peaceful/cloud-console/internal/api"
	"github.com/peaceful/cloud-console/internal/models"
)

type optionalInstanceInput struct {
	Instance string `json:"instance,omitempty" jsonschema:"Optional instance name to filter by"`
}

type assignDomainInput struct {
	Instance string `json:"instance" jsonschema:"Target instance name"`
	Domain   string `json:"domain" jsonschema:"Public hostname to route to the instance (e.g. app.example.com)"`
	Port     int    `json:"port,omitempty" jsonschema:"Container/instance port to proxy to (default 80)"`
}

type removeDomainInput struct {
	DomainID int64 `json:"domain_id" jsonschema:"Domain ID from list_domains"`
}

type addPortForwardInput struct {
	Instance    string `json:"instance" jsonschema:"Target instance name"`
	Protocol    string `json:"protocol,omitempty" jsonschema:"Protocol: tcp (default) or udp"`
	ListenPort  string `json:"listen_port" jsonschema:"Host port or range (e.g. 8080 or 50000-50019)"`
	TargetPort  string `json:"target_port,omitempty" jsonschema:"Instance port or range (defaults to listen_port)"`
	Description string `json:"description,omitempty" jsonschema:"Optional description"`
}

type removePortForwardInput struct {
	Instance string `json:"instance" jsonschema:"Target instance name"`
	ID       string `json:"id" jsonschema:"Port forward ID from list_port_forwards (e.g. net:tcp:8080)"`
}

type assignDedicatedIPInput struct {
	IPID     int64  `json:"ip_id" jsonschema:"Dedicated IP ID from list_dedicated_ips"`
	Instance string `json:"instance" jsonschema:"Target instance name"`
}

type unassignDedicatedIPInput struct {
	IPID int64 `json:"ip_id" jsonschema:"Dedicated IP ID from list_dedicated_ips"`
}

func (s *Server) registerNetworkTools() {
	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_domains",
		Description: "List public hostnames routed through Caddy, optionally filtered to one instance.",
		Annotations: readOnlyAnnotations("List Domains"),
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
			list, err := s.Domains.ListForInstance(ctx, inst)
			if err != nil {
				return nil, nil, err
			}
			return jsonResult(map[string]any{"domains": list, "count": len(list)})
		}
		list, err := s.Domains.List(ctx, p.Scope)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"domains": list, "count": len(list)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "assign_domain",
		Description: "Assign a public domain to an instance and sync Caddy reverse-proxy routing.",
		Annotations: writeAnnotations("Assign Domain", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in assignDomainInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		port := in.Port
		if port == 0 {
			port = 80
		}
		err = s.Domains.Add(ctx, in.Instance, in.Domain, port)
		s.App.Activity.Record(p.Username(), "Add domain", in.Instance, in.Domain, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Instance, "domain": in.Domain, "port": port})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "remove_domain",
		Description: "Remove a domain routing rule by ID and sync Caddy.",
		Annotations: writeAnnotations("Remove Domain", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in removeDomainInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		dom, err := s.App.DB.GetDomain(in.DomainID)
		if err != nil {
			return nil, nil, fmt.Errorf("domain %d not found", in.DomainID)
		}
		if err := s.checkInstanceAccess(p, dom.InstanceName); err != nil {
			return nil, nil, err
		}
		err = s.Domains.Delete(ctx, in.DomainID)
		s.App.Activity.Record(p.Username(), "Remove domain", dom.InstanceName, dom.Domain, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"deleted": in.DomainID, "domain": dom.Domain})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_port_forwards",
		Description: "List active host-to-instance TCP/UDP port forwards, optionally filtered to one instance.",
		Annotations: readOnlyAnnotations("List Port Forwards"),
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
		}
		raw := api.FilterPortForwards(ctx, s.Instances, s.App.DB, p.Scope, inst)
		return jsonResult(map[string]any{"port_forwards": raw, "count": len(raw)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "add_port_forward",
		Description: "Add a TCP or UDP port forward (single port or range) from the host to an instance.",
		Annotations: writeAnnotations("Add Port Forward", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in addPortForwardInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		proto := in.Protocol
		if proto == "" {
			proto = "tcp"
		}
		targetPort := in.TargetPort
		if targetPort == "" {
			targetPort = in.ListenPort
		}
		err = s.Instances.AddPortForward(ctx, in.Instance, proto, in.ListenPort, targetPort, in.Description)
		s.App.Activity.Record(p.Username(), "Add port forward", in.Instance, proto+":"+in.ListenPort+"->"+targetPort, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{
			"instance":    in.Instance,
			"protocol":    proto,
			"listen_port": in.ListenPort,
			"target_port": targetPort,
			"description": in.Description,
		})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "remove_port_forward",
		Description: "Remove a port forward rule from an instance by its ID.",
		Annotations: writeAnnotations("Remove Port Forward", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in removePortForwardInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := s.checkInstanceAccess(p, in.Instance); err != nil {
			return nil, nil, err
		}
		err = s.Instances.RemovePortForward(ctx, in.Instance, in.ID)
		s.App.Activity.Record(p.Username(), "Remove port forward", in.Instance, in.ID, err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(map[string]any{"instance": in.Instance, "deleted": in.ID})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "list_dedicated_ips",
		Description: "List dedicated public IPs (all pool IPs for admins, assigned IPs for non-admins).",
		Annotations: readOnlyAnnotations("List Dedicated IPs"),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ emptyInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requirePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		if p.Scope.All() {
			list, err := s.Instances.ListDedicatedIPs()
			if err != nil {
				return nil, nil, err
			}
			return jsonResult(map[string]any{"dedicated_ips": list, "count": len(list)})
		}
		byInst, err := s.App.DB.ListDedicatedIPsByInstanceScoped(p.Scope)
		if err != nil {
			return nil, nil, err
		}
		var out []models.DedicatedIP
		for _, list := range byInst {
			out = append(out, list...)
		}
		return jsonResult(map[string]any{"dedicated_ips": out, "count": len(out)})
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "assign_dedicated_ip",
		Description: "Assign an available dedicated IP from the pool to an instance (admin only).",
		Annotations: writeAnnotations("Assign Dedicated IP", false),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in assignDedicatedIPInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireAdminWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		ip, err := s.Instances.AssignDedicatedIP(ctx, in.IPID, strings.TrimSpace(in.Instance))
		s.App.Activity.Record(p.Username(), "Assign dedicated IP", in.Instance, strconv.FormatInt(in.IPID, 10), err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(ip)
	})

	sdkmcp.AddTool(s.mcpServer, &sdkmcp.Tool{
		Name:        "unassign_dedicated_ip",
		Description: "Unassign a dedicated IP from its current instance (admin only).",
		Annotations: writeAnnotations("Unassign Dedicated IP", true),
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in unassignDedicatedIPInput) (*sdkmcp.CallToolResult, any, error) {
		p, err := requireAdminWritePrincipal(ctx)
		if err != nil {
			return nil, nil, err
		}
		ip, err := s.Instances.UnassignDedicatedIP(ctx, in.IPID)
		s.App.Activity.Record(p.Username(), "Unassign dedicated IP", strconv.FormatInt(in.IPID, 10), "", err)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(ip)
	})
}
