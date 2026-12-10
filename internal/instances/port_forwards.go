package instances

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	incusapi "github.com/lxc/incus/v6/shared/api"

	"github.com/peaceful/cloud-console/internal/incus"
)

const defaultForwardNetwork = "incusbr0"

// PortRange is an inclusive TCP/UDP port or port range (1..65535).
type PortRange struct {
	Start int
	End   int
}

// String formats a single port as "21" and a range as "50000-50019".
func (r PortRange) String() string {
	if r.Start == r.End {
		return strconv.Itoa(r.Start)
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

// Width returns the number of ports covered by the range.
func (r PortRange) Width() int {
	if r.End < r.Start {
		return 0
	}
	return r.End - r.Start + 1
}

// RangesOverlap reports whether two inclusive port ranges share any port.
func RangesOverlap(a, b PortRange) bool {
	return a.Start <= b.End && b.Start <= a.End
}

// ParsePortSpec parses either a single port ("21") or an inclusive range
// ("50000-50019") within 1..65535.
func ParsePortSpec(raw string) (PortRange, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PortRange{}, fmt.Errorf("%w: port is required", ErrInvalidSpec)
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return PortRange{}, fmt.Errorf("%w: invalid port range %q (use start-end, e.g. 50000-50019)", ErrInvalidSpec, raw)
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
			return PortRange{}, fmt.Errorf("%w: port range %q must be between 1 and 65535 with start < end", ErrInvalidSpec, raw)
		}
		return PortRange{Start: start, End: end}, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return PortRange{}, fmt.Errorf("%w: port %q must be between 1 and 65535", ErrInvalidSpec, raw)
	}
	return PortRange{Start: p, End: p}, nil
}

// PortForward represents an active host-to-instance port forward rule.
type PortForward struct {
	ID           string // "net:<proto>:<listenPort>" or "proxy:<devName>"
	Source       string // "incus" | "proxy"
	Network      string
	ListenIP     string
	Protocol     string // "tcp" | "udp"
	ListenPort   string // "21" | "50000-50019"
	TargetPort   string // "21" | "50000-50019"
	TargetIP     string
	InstanceName string
	Description  string
}

// OccupiedPort describes a host port or range already bound or forwarded.
type OccupiedPort struct {
	Protocol string // "tcp" | "udp"
	Port     string // "22" | "50000-50019"
	Range    PortRange
	Source   string // "host" | "incus" | "proxy" | "nftables"
	Detail   string
}

// HostForwardListenIP resolves the host's public IP used for shared port
// forwards: database setting, CONSOLE_PUBLIC_IP, then auto-detected host IPv4.
func (s *Service) HostForwardListenIP() string {
	if s.app != nil && s.app.DB != nil {
		if v := strings.TrimSpace(s.app.DB.GetSetting("network.public_ip", "")); v != "" {
			if ip := parseAssignableIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	if s.app != nil && s.app.Cfg != nil {
		if v := strings.TrimSpace(s.app.Cfg.PublicIP); v != "" {
			if ip := parseAssignableIP(v); ip != nil {
				return ip.String()
			}
		}
	}
	return detectHostPublicIP()
}

func detectHostPublicIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(iface.Name, "incusbr") ||
			strings.HasPrefix(iface.Name, "docker") ||
			strings.HasPrefix(iface.Name, "br-") ||
			strings.HasPrefix(iface.Name, "veth") ||
			strings.HasPrefix(iface.Name, "virbr") ||
			strings.HasPrefix(iface.Name, "tailscale") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil && isGlobalPublicIPv4(ip4) {
					return ip4.String()
				}
			}
		}
	}
	return ""
}

func isGlobalPublicIPv4(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10 (Tailscale, ISP CGNAT).
	if ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127 {
		return false
	}
	return true
}

func (s *Service) forwardNetwork() string {
	if s.app == nil || s.app.Incus == nil {
		return defaultForwardNetwork
	}
	if n, err := s.app.Incus.Network(defaultForwardNetwork); err == nil && n != nil && n.Managed {
		return n.Name
	}
	if nets, err := s.app.Incus.Networks(); err == nil {
		for _, n := range nets {
			if n.Managed && (n.Type == "bridge" || n.Type == "ovn") {
				return n.Name
			}
		}
	}
	return defaultForwardNetwork
}

// ListPortForwards returns all active port forwards (Incus network forwards on
// the shared host IP plus any legacy per-instance proxy devices). If
// instanceName is non-empty, results are filtered to that instance.
func (s *Service) ListPortForwards(ctx context.Context, instanceName string) []PortForward {
	if s.app == nil || s.app.Incus == nil {
		return nil
	}

	// Build a map of private IP -> instance name so even manually created
	// Incus network forward ports can be attributed to their instance.
	ipToInstance := map[string]string{}
	var legacyProxies []PortForward
	if all, err := s.app.Incus.Instances(ctx); err == nil {
		for i := range all {
			inst := &all[i]
			for _, ip := range incus.InstanceIPs(inst) {
				if _, exists := ipToInstance[ip]; !exists {
					ipToInstance[ip] = inst.Name
				}
			}
			for _, dev := range inst.ExpandedDevices {
				if dev["type"] == "nic" {
					if v4 := strings.TrimSpace(dev["ipv4.address"]); v4 != "" {
						ipToInstance[v4] = inst.Name
					}
					if v6 := strings.TrimSpace(dev["ipv6.address"]); v6 != "" {
						ipToInstance[v6] = inst.Name
					}
				}
			}
			if instanceName == "" || inst.Name == instanceName {
				for devName, dev := range inst.Devices {
					if dev["type"] != "proxy" {
						continue
					}
					proto, listenPort := parseLegacyProxySpec(dev["listen"])
					_, targetPort := parseLegacyProxySpec(dev["connect"])
					if proto == "" || listenPort == "" || targetPort == "" {
						continue
					}
					legacyProxies = append(legacyProxies, PortForward{
						ID:           "proxy:" + devName,
						Source:       "proxy",
						ListenIP:     "0.0.0.0",
						Protocol:     proto,
						ListenPort:   listenPort,
						TargetPort:   targetPort,
						TargetIP:     "127.0.0.1",
						InstanceName: inst.Name,
						Description:  devName,
					})
				}
			}
		}
	}

	var out []PortForward
	network := s.forwardNetwork()
	listenIP := s.HostForwardListenIP()

	if listenIP != "" {
		if fwd, _, err := s.app.Incus.NetworkForward(network, listenIP); err == nil && fwd != nil && fwd.Config["target_address"] == "" {
			for _, p := range fwd.Ports {
				instName, label := parsePortForwardDesc(p.Description)
				if instName == "" {
					instName = ipToInstance[p.TargetAddress]
				}
				if instanceName != "" && instName != instanceName {
					continue
				}
				targetPort := strings.TrimSpace(p.TargetPort)
				if targetPort == "" {
					targetPort = p.ListenPort
				}
				out = append(out, PortForward{
					ID:           fmt.Sprintf("net:%s:%s", strings.ToLower(p.Protocol), p.ListenPort),
					Source:       "incus",
					Network:      network,
					ListenIP:     listenIP,
					Protocol:     strings.ToLower(p.Protocol),
					ListenPort:   p.ListenPort,
					TargetPort:   targetPort,
					TargetIP:     p.TargetAddress,
					InstanceName: instName,
					Description:  label,
				})
			}
		}
	}

	out = append(out, legacyProxies...)
	slices.SortFunc(out, func(a, b PortForward) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		ar, _ := ParsePortSpec(a.ListenPort)
		br, _ := ParsePortSpec(b.ListenPort)
		if ar.Start != br.Start {
			return ar.Start - br.Start
		}
		return strings.Compare(a.InstanceName, b.InstanceName)
	})
	return out
}

// AddPortForward exposes a guest TCP/UDP port or range on the host's public IP
// via an Incus network forward. The instance's private IP is pinned on its NIC
// so the rule survives restarts and rebuilds.
func (s *Service) AddPortForward(ctx context.Context, instanceName, proto, listenPortSpec, targetPortSpec, description string) error {
	if s.hasActiveJob(instanceName) {
		return ErrBusy
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("%w: protocol must be tcp or udp", ErrInvalidSpec)
	}

	listenRange, err := ParsePortSpec(listenPortSpec)
	if err != nil {
		return fmt.Errorf("host port: %w", err)
	}
	if strings.TrimSpace(targetPortSpec) == "" {
		targetPortSpec = listenRange.String()
	}
	targetRange, err := ParsePortSpec(targetPortSpec)
	if err != nil {
		return fmt.Errorf("instance port: %w", err)
	}
	if listenRange.Width() == 1 && targetRange.Width() > 1 {
		return fmt.Errorf("%w: cannot map a single host port to a port range", ErrInvalidSpec)
	}
	if listenRange.Width() > 1 && targetRange.Width() > 1 && listenRange.Width() != targetRange.Width() {
		return fmt.Errorf("%w: host port range (%d ports) and instance port range (%d ports) must have the same size",
			ErrInvalidSpec, listenRange.Width(), targetRange.Width())
	}

	cleanDesc := strings.TrimSpace(strings.ReplaceAll(description, "|", "-"))
	if len(cleanDesc) > 64 {
		cleanDesc = cleanDesc[:64]
	}

	s.portForwardMu.Lock()
	defer s.portForwardMu.Unlock()

	listenIP := s.HostForwardListenIP()
	if listenIP == "" {
		return fmt.Errorf("%w: could not determine the host public IP; set CONSOLE_PUBLIC_IP", ErrInvalidSpec)
	}

	network := s.forwardNetwork()

	// Reject collisions with any host listener, existing Incus forward, proxy
	// device, or external nftables DNAT rule.
	for _, occ := range s.ListOccupiedPorts(ctx, listenIP) {
		if strings.EqualFold(occ.Protocol, proto) && RangesOverlap(listenRange, occ.Range) {
			detail := occ.Detail
			if detail == "" {
				detail = occ.Source
			}
			return fmt.Errorf("%w: %s %s conflicts with %s (%s)",
				ErrInvalidSpec, strings.ToUpper(proto), listenRange.String(), occ.Port, detail)
		}
	}

	// Refuse to share an IP that is already dedicated 1:1 to a single instance.
	if s.app.DB != nil {
		if dips, err := s.app.DB.ListDedicatedIPs(); err == nil {
			for _, dip := range dips {
				if dip.EffectiveListenIP() == listenIP && dip.Network == network {
					return fmt.Errorf("%w: %s is registered as a dedicated 1:1 IP", ErrInvalidSpec, listenIP)
				}
			}
		}
	}

	full, err := s.app.Incus.InstanceFull(instanceName)
	if err != nil {
		if incus.IsNotFound(err) {
			return ErrNotFound
		}
		return err
	}

	wantV4 := isIPv4(listenIP)
	nicName, targetIP, err := findInstanceNetworkTarget(full, network, wantV4)
	if err != nil {
		return err
	}

	// Pin the private IP on the NIC so DHCP leases do not drift across restarts.
	s.pinNICAddress(ctx, &full.Instance, nicName, targetIP, wantV4)

	portEntry := incusapi.NetworkForwardPort{
		Description:   formatPortForwardDesc(instanceName, cleanDesc),
		Protocol:      proto,
		ListenPort:    listenRange.String(),
		TargetPort:    targetRange.String(),
		TargetAddress: targetIP,
	}

	fwd, etag, err := s.app.Incus.NetworkForward(network, listenIP)
	if err != nil {
		if !incus.IsNotFound(err) {
			return err
		}
		post := incusapi.NetworkForwardsPost{
			ListenAddress: listenIP,
			NetworkForwardPut: incusapi.NetworkForwardPut{
				Description: "cloud-console: port forwards",
				Ports:       []incusapi.NetworkForwardPort{portEntry},
			},
		}
		return s.app.Incus.CreateNetworkForward(network, post)
	}

	if fwd.Config["target_address"] != "" {
		return fmt.Errorf("%w: %s already has a 1:1 catch-all network forward", ErrInvalidSpec, listenIP)
	}
	for _, existing := range fwd.Ports {
		if !strings.EqualFold(existing.Protocol, proto) {
			continue
		}
		if exRange, perr := ParsePortSpec(existing.ListenPort); perr == nil && RangesOverlap(listenRange, exRange) {
			return fmt.Errorf("%w: %s %s overlaps existing forward %s",
				ErrInvalidSpec, strings.ToUpper(proto), listenRange.String(), existing.ListenPort)
		}
	}

	put := fwd.Writable()
	put.Ports = append(put.Ports, portEntry)
	return s.app.Incus.UpdateNetworkForward(network, listenIP, put, etag)
}

// RemovePortForward removes either an Incus network forward port ("net:<proto>:<listenPort>")
// or a legacy per-instance proxy device ("proxy:<devName>" or "<devName>").
// When instanceName is non-empty, the rule must belong to that instance.
func (s *Service) RemovePortForward(ctx context.Context, instanceName, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: port forward identifier is required", ErrInvalidSpec)
	}

	if strings.HasPrefix(id, "net:") {
		parts := strings.SplitN(id, ":", 3)
		if len(parts) != 3 {
			return fmt.Errorf("%w: invalid port forward %q", ErrInvalidSpec, id)
		}
		proto := strings.ToLower(parts[1])
		listenPort := parts[2]
		if instanceName != "" && s.hasActiveJob(instanceName) {
			return ErrBusy
		}

		s.portForwardMu.Lock()
		defer s.portForwardMu.Unlock()

		network := s.forwardNetwork()
		listenIP := s.HostForwardListenIP()
		if listenIP == "" {
			return fmt.Errorf("%w: host public IP is not configured", ErrInvalidSpec)
		}

		fwd, etag, err := s.app.Incus.NetworkForward(network, listenIP)
		if err != nil {
			if incus.IsNotFound(err) {
				return fmt.Errorf("%w: port forward was not found", ErrInvalidSpec)
			}
			return err
		}

		// Resolve instance IP when verifying ownership of rules without a
		// console description.
		var instIPs map[string]bool
		if instanceName != "" {
			instIPs = map[string]bool{}
			if full, ferr := s.app.Incus.InstanceFull(instanceName); ferr == nil {
				for _, ip := range incus.InstanceIPs(full) {
					instIPs[ip] = true
				}
				for _, dev := range full.ExpandedDevices {
					if dev["type"] == "nic" && dev["ipv4.address"] != "" {
						instIPs[dev["ipv4.address"]] = true
					}
				}
			}
		}

		put := fwd.Writable()
		kept := make([]incusapi.NetworkForwardPort, 0, len(put.Ports))
		removed := false
		for _, p := range put.Ports {
			if strings.EqualFold(p.Protocol, proto) && p.ListenPort == listenPort {
				if instanceName != "" {
					ownerName, _ := parsePortForwardDesc(p.Description)
					if ownerName != instanceName && !instIPs[p.TargetAddress] {
						return fmt.Errorf("%w: port forward does not belong to %s", ErrInvalidSpec, instanceName)
					}
				}
				removed = true
				continue
			}
			kept = append(kept, p)
		}
		if !removed {
			return fmt.Errorf("%w: port forward %s %s was not found", ErrInvalidSpec, strings.ToUpper(proto), listenPort)
		}
		if len(kept) == 0 && put.Config["target_address"] == "" {
			return s.app.Incus.DeleteNetworkForward(network, listenIP)
		}
		put.Ports = kept
		return s.app.Incus.UpdateNetworkForward(network, listenIP, put, etag)
	}

	// Legacy per-instance proxy device fallback.
	devName := strings.TrimPrefix(id, "proxy:")
	if instanceName == "" {
		return fmt.Errorf("%w: instance name is required to remove proxy device %q", ErrInvalidSpec, devName)
	}
	if s.hasActiveJob(instanceName) {
		return ErrBusy
	}
	inst, err := s.app.Incus.Instance(instanceName)
	if err != nil {
		if incus.IsNotFound(err) {
			return ErrNotFound
		}
		return err
	}
	dev, ok := inst.Devices[devName]
	if !ok || dev["type"] != "proxy" {
		return fmt.Errorf("%w: port forward %q was not found", ErrInvalidSpec, devName)
	}
	put := cloneInstancePut(inst)
	delete(put.Devices, devName)
	return s.app.Incus.UpdateInstance(ctx, instanceName, put)
}

// releasePortForwards removes all shared-host port forward rules pointing at
// instanceName when the instance is deleted.
func (s *Service) releasePortForwards(ctx context.Context, instanceName string) {
	if s.app == nil || s.app.Incus == nil {
		return
	}
	s.portForwardMu.Lock()
	defer s.portForwardMu.Unlock()

	network := s.forwardNetwork()
	listenIP := s.HostForwardListenIP()
	if listenIP == "" {
		return
	}
	fwd, etag, err := s.app.Incus.NetworkForward(network, listenIP)
	if err != nil || fwd == nil {
		return
	}
	put := fwd.Writable()
	kept := make([]incusapi.NetworkForwardPort, 0, len(put.Ports))
	changed := false
	for _, p := range put.Ports {
		owner, _ := parsePortForwardDesc(p.Description)
		if owner == instanceName {
			changed = true
			continue
		}
		kept = append(kept, p)
	}
	if !changed {
		return
	}
	if len(kept) == 0 && put.Config["target_address"] == "" {
		if err := s.app.Incus.DeleteNetworkForward(network, listenIP); err != nil {
			s.app.Log.Warn("could not delete empty network forward on instance delete", "instance", instanceName, "err", err)
		}
		return
	}
	put.Ports = kept
	if err := s.app.Incus.UpdateNetworkForward(network, listenIP, put, etag); err != nil {
		s.app.Log.Warn("could not release port forwards on instance delete", "instance", instanceName, "err", err)
	}
}

// renamePortForwards updates port forward descriptions when an instance is renamed.
func (s *Service) renamePortForwards(ctx context.Context, oldName, newName string) {
	if s.app == nil || s.app.Incus == nil {
		return
	}
	s.portForwardMu.Lock()
	defer s.portForwardMu.Unlock()

	network := s.forwardNetwork()
	listenIP := s.HostForwardListenIP()
	if listenIP == "" {
		return
	}
	fwd, etag, err := s.app.Incus.NetworkForward(network, listenIP)
	if err != nil || fwd == nil {
		return
	}
	put := fwd.Writable()
	changed := false
	for i := range put.Ports {
		owner, label := parsePortForwardDesc(put.Ports[i].Description)
		if owner == oldName {
			put.Ports[i].Description = formatPortForwardDesc(newName, label)
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := s.app.Incus.UpdateNetworkForward(network, listenIP, put, etag); err != nil {
		s.app.Log.Warn("could not update port forwards on rename", "from", oldName, "to", newName, "err", err)
	}
}

// syncPortForwards re-pins the instance's private IP and updates target
// addresses in the shared network forward after a rebuild.
func (s *Service) syncPortForwards(ctx context.Context, instanceName string) {
	if s.app == nil || s.app.Incus == nil {
		return
	}
	s.portForwardMu.Lock()
	defer s.portForwardMu.Unlock()

	network := s.forwardNetwork()
	listenIP := s.HostForwardListenIP()
	if listenIP == "" {
		return
	}
	fwd, etag, err := s.app.Incus.NetworkForward(network, listenIP)
	if err != nil || fwd == nil {
		return
	}
	hasAny := false
	for _, p := range fwd.Ports {
		owner, _ := parsePortForwardDesc(p.Description)
		if owner == instanceName {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return
	}

	full, err := s.app.Incus.InstanceFull(instanceName)
	if err != nil {
		return
	}
	wantV4 := isIPv4(listenIP)
	nicName, targetIP, err := findInstanceNetworkTarget(full, network, wantV4)
	if err != nil || targetIP == "" {
		return
	}
	s.pinNICAddress(ctx, &full.Instance, nicName, targetIP, wantV4)

	put := fwd.Writable()
	changed := false
	for i := range put.Ports {
		owner, _ := parsePortForwardDesc(put.Ports[i].Description)
		if owner == instanceName && put.Ports[i].TargetAddress != targetIP {
			put.Ports[i].TargetAddress = targetIP
			changed = true
		}
	}
	if !changed {
		return
	}
	if err := s.app.Incus.UpdateNetworkForward(network, listenIP, put, etag); err != nil {
		s.app.Log.Warn("could not re-sync port forwards after rebuild", "instance", instanceName, "err", err)
	}
}

// ListOccupiedPorts returns every TCP/UDP port or range currently occupied on
// the host's public IP by host listeners, Incus network forwards, legacy proxy
// devices, or external nftables DNAT rules.
func (s *Service) ListOccupiedPorts(ctx context.Context, listenIP string) []OccupiedPort {
	if listenIP == "" {
		listenIP = s.HostForwardListenIP()
	}

	var out []OccupiedPort
	seen := map[string]bool{}
	add := func(o OccupiedPort) {
		key := fmt.Sprintf("%s:%s:%s", o.Source, o.Protocol, o.Port)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, o)
	}

	// 1. Host listening sockets bound to 0.0.0.0, ::, or listenIP.
	for _, h := range readHostListeningPorts("/proc/net", listenIP) {
		add(h)
	}

	// 2. External nftables DNAT rules (outside table inet incus).
	for _, n := range readExternalNftDNAT(ctx, listenIP) {
		add(n)
	}

	// 3. Incus network forwards on listenIP + legacy proxy devices.
	if s.app != nil && s.app.Incus != nil {
		for _, pf := range s.ListPortForwards(ctx, "") {
			r, err := ParsePortSpec(pf.ListenPort)
			if err != nil {
				continue
			}
			detail := pf.TargetIP + ":" + pf.TargetPort
			if pf.InstanceName != "" {
				detail = pf.InstanceName + " (" + detail + ")"
			}
			if pf.Description != "" && pf.Source == "incus" {
				detail += " — " + pf.Description
			}
			add(OccupiedPort{
				Protocol: pf.Protocol,
				Port:     r.String(),
				Range:    r,
				Source:   pf.Source,
				Detail:   detail,
			})
		}
	}

	slices.SortFunc(out, func(a, b OccupiedPort) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		if a.Range.Start != b.Range.Start {
			return a.Range.Start - b.Range.Start
		}
		return strings.Compare(a.Source, b.Source)
	})
	return out
}

func formatPortForwardDesc(instanceName, label string) string {
	if label == "" {
		return instanceName
	}
	return instanceName + " | " + label
}

func parsePortForwardDesc(desc string) (instanceName, label string) {
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return "", ""
	}
	if left, right, ok := strings.Cut(desc, "|"); ok {
		return strings.TrimSpace(left), strings.TrimSpace(right)
	}
	// If it looks like a valid instance name, treat it as the instance name.
	if ValidateName(desc) == nil {
		return desc, ""
	}
	return "", desc
}

func parseLegacyProxySpec(raw string) (string, string) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) < 3 {
		return "", ""
	}
	proto := strings.ToLower(parts[0])
	port := parts[len(parts)-1]
	if _, err := ParsePortSpec(port); err != nil {
		return "", ""
	}
	return proto, port
}

// --- host socket & nftables inspection ------------------------------------

func readHostListeningPorts(procNetDir, listenIP string) []OccupiedPort {
	procNames := readSSProcessMap()
	targetIP := net.ParseIP(listenIP)

	type spec struct {
		file  string
		proto string
		v6    bool
		state string
	}
	files := []spec{
		{file: "tcp", proto: "tcp", v6: false, state: "0A"},
		{file: "tcp6", proto: "tcp", v6: true, state: "0A"},
		{file: "udp", proto: "udp", v6: false, state: "07"},
		{file: "udp6", proto: "udp", v6: true, state: "07"},
	}

	var out []OccupiedPort
	seen := map[string]bool{}
	for _, sp := range files {
		f, err := os.Open(filepath.Join(procNetDir, sp.file))
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 || fields[3] != sp.state {
				continue
			}
			ip, port, ok := parseProcNetAddr(fields[1], sp.v6)
			if !ok || port <= 0 || port > 65535 {
				continue
			}
			if !bindsPublicListenIP(ip, targetIP) {
				continue
			}
			key := fmt.Sprintf("%s:%d", sp.proto, port)
			if seen[key] {
				continue
			}
			seen[key] = true
			detail := procNames[key]
			if detail == "" {
				detail = wellKnownPortName(sp.proto, port)
			}
			if detail == "" {
				detail = "host service"
			}
			out = append(out, OccupiedPort{
				Protocol: sp.proto,
				Port:     strconv.Itoa(port),
				Range:    PortRange{Start: port, End: port},
				Source:   "host",
				Detail:   detail,
			})
		}
		_ = f.Close()
	}
	return out
}

func bindsPublicListenIP(bound, targetIP net.IP) bool {
	if bound == nil {
		return false
	}
	if bound.IsUnspecified() {
		return true
	}
	if targetIP != nil && bound.Equal(targetIP) {
		return true
	}
	return false
}

func parseProcNetAddr(raw string, v6 bool) (net.IP, int, bool) {
	ipHex, portHex, ok := strings.Cut(raw, ":")
	if !ok {
		return nil, 0, false
	}
	port64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return nil, 0, false
	}
	if !v6 {
		if len(b) != 4 {
			return nil, 0, false
		}
		// /proc/net/tcp stores IPv4 in host (little-endian) byte order on x86/arm64.
		return net.IPv4(b[3], b[2], b[1], b[0]), int(port64), true
	}
	if len(b) != 16 {
		return nil, 0, false
	}
	ip := make(net.IP, 16)
	for i := 0; i < 16; i += 4 {
		ip[i] = b[i+3]
		ip[i+1] = b[i+2]
		ip[i+2] = b[i+1]
		ip[i+3] = b[i]
	}
	return ip, int(port64), true
}

func readSSProcessMap() map[string]string {
	out := map[string]string{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "ss", "-H", "-tulpn").Output()
	if err != nil {
		return out
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		local := fields[4]
		idx := strings.LastIndex(local, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(local[idx+1:])
		if err != nil {
			continue
		}
		// Extract first quoted process name from users:(("sshd",pid=...))
		if q1 := strings.Index(line, `(("`); q1 >= 0 {
			rest := line[q1+3:]
			if q2 := strings.Index(rest, `"`); q2 > 0 {
				key := fmt.Sprintf("%s:%d", proto, port)
				if _, exists := out[key]; !exists {
					out[key] = rest[:q2]
				}
			}
		}
	}
	return out
}

func wellKnownPortName(proto string, port int) string {
	switch port {
	case 22:
		return "ssh"
	case 53:
		return "dns"
	case 80:
		return "http"
	case 443:
		if proto == "udp" {
			return "https/http3"
		}
		return "https"
	}
	return ""
}

// readExternalNftDNAT inspects the live nftables ruleset for DNAT rules outside
// Incus's own "incus" table so manually configured forwards (like ftps_forward)
// are visible and protected from port collisions.
func readExternalNftDNAT(ctx context.Context, listenIP string) []OccupiedPort {
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(tctx, "nft", "-j", "list", "ruleset").Output()
	if err != nil || len(raw) == 0 {
		return nil
	}
	return parseExternalNftDNAT(raw, listenIP)
}

func parseExternalNftDNAT(raw []byte, listenIP string) []OccupiedPort {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Table string            `json:"table"`
				Chain string            `json:"chain"`
				Expr  []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}

	var out []OccupiedPort
	for _, item := range doc.Nftables {
		if item.Rule == nil || item.Rule.Table == "incus" {
			continue
		}
		var (
			daddr    string
			proto    string
			portSpec string
			dnatTo   string
		)
		for _, exprRaw := range item.Rule.Expr {
			var expr map[string]json.RawMessage
			if err := json.Unmarshal(exprRaw, &expr); err != nil {
				continue
			}
			if matchRaw, ok := expr["match"]; ok {
				var m struct {
					Left struct {
						Payload *struct {
							Protocol string `json:"protocol"`
							Field    string `json:"field"`
						} `json:"payload"`
					} `json:"left"`
					Right json.RawMessage `json:"right"`
				}
				if err := json.Unmarshal(matchRaw, &m); err == nil && m.Left.Payload != nil {
					p := m.Left.Payload
					if (p.Protocol == "ip" || p.Protocol == "ip6") && p.Field == "daddr" {
						var s string
						if json.Unmarshal(m.Right, &s) == nil {
							daddr = s
						}
					}
					if (p.Protocol == "tcp" || p.Protocol == "udp") && p.Field == "dport" {
						proto = p.Protocol
						portSpec = parseNftPortValue(m.Right)
					}
				}
			}
			if dnatRaw, ok := expr["dnat"]; ok {
				var d struct {
					Addr string          `json:"addr"`
					Port json.RawMessage `json:"port"`
				}
				if err := json.Unmarshal(dnatRaw, &d); err == nil && d.Addr != "" {
					dnatTo = d.Addr
					if tp := parseNftPortValue(d.Port); tp != "" {
						dnatTo += ":" + tp
					}
				}
			}
		}
		if dnatTo == "" || proto == "" || portSpec == "" {
			continue
		}
		if listenIP != "" && daddr != "" && daddr != listenIP {
			continue
		}
		r, err := ParsePortSpec(portSpec)
		if err != nil {
			continue
		}
		out = append(out, OccupiedPort{
			Protocol: proto,
			Port:     r.String(),
			Range:    r,
			Source:   "nftables",
			Detail:   fmt.Sprintf("nft %s -> %s", item.Rule.Table, dnatTo),
		})
	}
	return out
}

func parseNftPortValue(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var num int
	if err := json.Unmarshal(raw, &num); err == nil && num > 0 {
		return strconv.Itoa(num)
	}
	var obj struct {
		Range []int `json:"range"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && len(obj.Range) == 2 {
		return fmt.Sprintf("%d-%d", obj.Range[0], obj.Range[1])
	}
	return ""
}
