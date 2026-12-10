package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/incus"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/snapshots"
)

// isHTMX reports whether the request was issued by HTMX (AJAX) rather than a
// plain form submission. HTMX responses use out-of-band swaps so the page
// updates in place instead of fully reloading.
func isHTMX(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true"
}

// --- dashboard ------------------------------------------------------------

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	scope := scopeFrom(r)

	list, err := s.Instances.List(r.Context(), scope)
	if err != nil {
		s.renderError(w, r, "Getting started", "getting-started", err)
		return
	}

	totals, err := s.Instances.Totals(r.Context(), list, scope)
	if err != nil {
		s.log.Warn("could not compute totals", "err", err)
	}

	host, err := s.Monitoring.HostStats()
	if err != nil {
		s.log.Warn("could not read host stats", "err", err)
		host = &monitoringHostFallback
	}

	activity, err := s.App.DB.ListActivityScoped(scope, 8, 0)
	if err != nil {
		s.log.Warn("could not read activity", "err", err)
	}

	data := dashboardData{
		baseData:  s.withJobs(s.newBase(w, r, "getting-started", "Getting started"), r),
		Instances: list,
		Totals:    totals,
		Host:      host,
		Activity:  activity,
		S3Enabled: s.Backups.S3Configured(),
	}
	// The navigation badge follows the live list, not just tracked instances.
	data.InstanceCount = len(list)

	s.render(w, r, "dashboard", http.StatusOK, data)
}

// --- instances list -------------------------------------------------------

func (s *Server) handleInstances(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))

	list, err := s.Instances.List(r.Context(), scopeFrom(r))
	if err != nil {
		s.renderError(w, r, "Instances", "instances", err)
		return
	}

	if query != "" {
		list = filterInstances(list, query)
	}

	running, stopped := instances.CountByStatus(list)

	vms, containers := 0, 0
	for _, inst := range list {
		if inst.Kind == instances.KindVM {
			vms++
		} else {
			containers++
		}
	}

	data := instancesData{
		baseData:   s.withJobs(s.newBase(w, r, "instances", "Instances"), r),
		Instances:  list,
		Groups:     s.groupByPool(list),
		Running:    running,
		Stopped:    stopped,
		VMs:        vms,
		Containers: containers,
	}
	data.InstanceCount = len(list)

	s.render(w, r, "instances", http.StatusOK, data)
}

// filterInstances matches on name, image label, owner or domain.
func filterInstances(list []instances.Instance, query string) []instances.Instance {
	q := strings.ToLower(query)

	out := make([]instances.Instance, 0, len(list))
	for _, inst := range list {
		haystack := strings.ToLower(inst.Name + " " + inst.ImageLabel + " " + inst.Image + " " +
			inst.Owner + " " + inst.PrimaryHost + " " + inst.Status + " " + inst.Kind)
		for _, d := range inst.Domains {
			haystack += " " + strings.ToLower(d.Domain)
		}
		if strings.Contains(haystack, q) {
			out = append(out, inst)
		}
	}
	return out
}

// groupByPool arranges instances under their storage pool, mirroring the
// Lightsail region/zone grouping.
func (s *Server) groupByPool(list []instances.Instance) []poolGroup {
	index := map[string]int{}
	var groups []poolGroup
	drivers := s.poolDrivers()

	for _, inst := range list {
		name := inst.StoragePool
		pos, ok := index[name]
		if !ok {
			groups = append(groups, poolGroup{Name: name, Driver: drivers[name]})
			pos = len(groups) - 1
			index[name] = pos
		}
		groups[pos].Instances = append(groups[pos].Instances, inst)
	}

	sort.Slice(groups, func(i, j int) bool {
		// Named pools first, unassigned last.
		if groups[i].Name == "" {
			return false
		}
		if groups[j].Name == "" {
			return true
		}
		return groups[i].Name < groups[j].Name
	})

	return groups
}

// --- create wizard --------------------------------------------------------

func (s *Server) handleCreatePage(w http.ResponseWriter, r *http.Request) {
	if err := checkWriteAccess(r); err != nil {
		s.setFlash(w, "err", err.Error())
		http.Redirect(w, r, "/instances", http.StatusSeeOther)
		return
	}
	data, err := s.createData(w, r)
	if err != nil {
		s.renderError(w, r, "Create an instance", "instances", err)
		return
	}
	s.render(w, r, "create", http.StatusOK, data)
}

// handleBlueprints re-renders the blueprint grid when the platform changes.
func (s *Server) handleBlueprints(w http.ResponseWriter, r *http.Request) {
	data, err := s.createData(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if err := s.Renderer.RenderPartial(w, "create", "blueprint_grid", data); err != nil {
		s.log.Error("render blueprints", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// createData assembles the wizard state, honouring query parameters so the
// platform and image selections survive an HTMX re-render.
func (s *Server) createData(w http.ResponseWriter, r *http.Request) (createData, error) {
	defaultImage := "ubuntu-24.04"
	platform := r.URL.Query().Get("platform")
	selectedImage := r.URL.Query().Get("image")

	if platform == "" {
		platform = "os"
	}

	catalog := incus.DefaultCatalog()

	images := make([]incus.Image, 0, len(catalog))
	for _, img := range catalog {
		if platform == "apps" {
			if img.Category != "app" {
				continue
			}
		} else if img.Category != "os" {
			continue
		}
		images = append(images, img)
	}

	if len(images) > 0 {
		defaultImage = images[0].ID
	}
	if selectedImage == "" {
		selectedImage = defaultImage
	}

	pools := []poolInfo{}
	if raw, err := s.Instances.StoragePools(); err == nil {
		for _, p := range raw {
			pools = append(pools, poolInfo{Name: p.Name, Driver: p.Driver})
		}
	}

	defaultPool := s.Instances.DefaultStoragePool()

	sizes := DefaultSizes()

	data := createData{
		baseData:     s.newBase(w, r, "instances", "Create an instance"),
		Platforms:    platformInfos(catalog),
		Images:       images,
		Sizes:        sizes,
		Pools:        pools,
		DefaultImage: defaultImage,
		Form: createForm{
			Platform:    platform,
			Image:       selectedImage,
			Kind:        instances.KindContainer,
			Size:        sizes[2].Value(),
			StoragePool: defaultPool,
			CPU:         sizes[2].CPU,
			MemoryMB:    sizes[2].MemoryMB,
			DiskGB:      sizes[2].DiskGB,
		},
	}

	// Administrators may create an instance on behalf of another tenant.
	if checkAdminAccess(r) == nil {
		if users, err := s.App.DB.ListUsers(); err == nil {
			data.Owners = users
		}
	}

	// Saved keys belong to the instance owner, not necessarily the actor.
	data.SSHKeys = s.createKeyOptions(r)
	data.DefaultLaunchScript = s.Instances.GetDefaultLaunchScript()

	return data, nil
}

func platformInfos(catalog []incus.Image) []platformInfo {
	var osCount, appCount int
	for _, img := range catalog {
		if img.Category == "app" {
			appCount++
		} else {
			osCount++
		}
	}

	return []platformInfo{
		{
			ID: "apps", Label: "Linux apps", Count: appCount,
			Description: "Pre-configured application stacks with a web server, runtime and database.",
		},
		{
			ID: "os", Label: "Linux operating system", Count: osCount,
			Description: "Start from a clean Ubuntu, Debian, AlmaLinux or Alpine image.",
		},
	}
}

func (s *Server) handleCreateSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, "/create", err)
		return
	}

	user := userFrom(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	if err := checkWriteAccess(r); err != nil {
		s.App.Activity.Record(user.Username, "Create instance", "", "", err)
		s.fail(w, r, "/create", err)
		return
	}

	// Non-admins always own what they create. Administrators may pick another
	// tenant from the wizard; an unknown or missing id means "me".
	ownerID, ownerName := user.ID, user.Username
	if checkAdminAccess(r) == nil {
		if raw := strings.TrimSpace(r.FormValue("owner_id")); raw != "" {
			id, perr := strconv.ParseInt(raw, 10, 64)
			if perr != nil || id <= 0 {
				s.fail(w, r, "/create", errors.New("the selected owner no longer exists"))
				return
			}
			target, err := s.App.DB.GetUser(id)
			if err != nil {
				s.fail(w, r, "/create", errors.New("the selected owner no longer exists"))
				return
			}
			ownerID, ownerName = target.ID, target.Username
		}
	}

	req := instances.CreateRequest{
		Name:         strings.ToLower(strings.TrimSpace(r.FormValue("name"))),
		ImageID:      r.FormValue("image"),
		Kind:         strings.TrimSpace(r.FormValue("kind")),
		RootPassword: r.FormValue("root_password"),
		SSHKey:       strings.TrimSpace(r.FormValue("ssh_key")),
		LaunchScript:            r.FormValue("launch_script"),
		SkipDefaultLaunchScript: r.FormValue("use_default_launch_script") == "0" || (r.FormValue("default_launch_script_present") == "1" && r.FormValue("use_default_launch_script") != "1"),
		Domain:                  strings.TrimSpace(r.FormValue("domain")),
		Notes:        strings.TrimSpace(r.FormValue("notes")),
		StoragePool:  r.FormValue("storage_pool"),
		OwnerID:      ownerID,
		OwnerName:    ownerName,
	}
	if req.Kind == "" {
		req.Kind = instances.KindContainer
	}

	// A saved key is resolved against the instance owner's vault, never the
	// actor's. Even an admin creating on behalf of a tenant cannot select a
	// key from a different tenant, because the ID is looked up with ownerID.
	if raw := strings.TrimSpace(r.FormValue("ssh_key_id")); raw != "" {
		id, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || id <= 0 {
			s.fail(w, r, "/create", errors.New("the selected key is not available for this account"))
			return
		}
		key, kerr := s.App.DB.GetSSHKeyForUser(ownerID, id)
		if kerr != nil {
			s.fail(w, r, "/create", errors.New("the selected key is not available for this account"))
			return
		}
		if verr := instances.ValidateSSHKey(key.PublicKey); verr != nil {
			s.fail(w, r, "/create", errors.New("the selected key is invalid"))
			return
		}
		req.SSHKey = key.PublicKey
	}

	// A preset plan carries its own resources; "custom" uses the number fields.
	if sizeValue := r.FormValue("size"); sizeValue != "" && sizeValue != "custom" {
		cpu, memMB, diskGB, ok := ParseSizeValue(sizeValue)
		if !ok {
			s.fail(w, r, "/create", errors.New("could not read the selected plan"))
			return
		}
		req.CPU, req.MemoryMB, req.DiskGB = cpu, memMB, diskGB
	} else {
		req.CPU = atoiDefault(r.FormValue("cpu"), 2)
		req.MemoryMB = atoiDefault(r.FormValue("memory_mb"), 2048)
		req.DiskGB = atoiDefault(r.FormValue("disk_gb"), 40)
	}

	if err := req.Validate(); err != nil {
		s.App.Activity.Record(user.Username, "Create instance", req.Name, "", err)
		s.fail(w, r, "/create", err)
		return
	}

	job, err := s.Instances.EnqueueCreate(user.Username, req)
	if err != nil {
		s.App.Activity.Record(user.Username, "Create instance", req.Name, "", err)
		s.fail(w, r, "/create", err)
		return
	}

	s.App.Activity.Record(user.Username, "Create instance", req.Name,
		"queued as job "+job.ID, nil)

	// Always land on /instances where the job tracker lives. Do not use
	// redirectBack here: the Referer is /create, which would leave the user
	// on the wizard with no progress feedback.
	s.setFlash(w, "ok", "Creating "+req.Name+" — this takes a moment.")
	http.Redirect(w, r, "/instances", http.StatusSeeOther)
}

// --- instance detail ------------------------------------------------------

func (s *Server) handleInstance(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	tab := normaliseTab(r.URL.Query().Get("tab"))
	window := normaliseWindow(r.URL.Query().Get("window"))

	data, err := s.instanceData(w, r, name, tab, window)
	if err != nil {
		if errors.Is(err, instances.ErrNotFound) || incus.IsNotFound(err) {
			s.setFlash(w, "err", "Instance "+name+" was not found.")
			http.Redirect(w, r, "/instances", http.StatusSeeOther)
			return
		}
		s.renderError(w, r, name, "instances", err)
		return
	}

	s.render(w, r, "instance", http.StatusOK, data)
}

// handleInstanceTab renders a single tab panel for HTMX navigation.
func (s *Server) handleInstanceTab(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	tab := normaliseTab(r.PathValue("tab"))
	window := normaliseWindow(r.URL.Query().Get("window"))

	data, err := s.instanceData(w, r, name, tab, window)
	if err != nil {
		http.Error(w, friendlyError(err), http.StatusNotFound)
		return
	}

	if err := s.Renderer.RenderPartial(w, "instance", "tab_"+tab, data); err != nil {
		s.log.Error("render instance tab", "err", err, "tab", tab)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *Server) instanceData(w http.ResponseWriter, r *http.Request, name, tab, window string) (instanceData, error) {
	inst, err := s.Instances.Get(r.Context(), name)
	if err != nil {
		return instanceData{}, err
	}

	windowDuration, windowLabel := windowDuration(window)

	data := instanceData{
		baseData:          s.withJobs(s.newBase(w, r, "instances", name), r),
		Inst:              inst,
		Tab:               tab,
		Tabs:              instanceTabs(),
		Window:            window,
		Windows:           windowOptions(window),
		WindowLabel:       windowLabel,
		SampleInterval:    s.App.Cfg.MetricsIntervalSeconds,
		Images:            incus.DefaultCatalog(),
		Sizes:             DefaultSizes(),
		S3Enabled:         s.Backups.S3Configured(),
		S3Bucket:          s.Backups.S3Bucket(),
		CaddyEnabled:      s.Domains.CaddyEnabled(),
		PublicIP:          publicIPFor(s.App, r),
		SuggestedSnapshot: snapshots.SuggestName(timeNow()),
		SuggestedBackup:   backups.SuggestName(name, timeNow()),
	}

	switch tab {
	case "metrics":
		samples, err := s.Monitoring.History(name, windowDuration)
		if err != nil {
			s.log.Warn("could not read metrics", "instance", name, "err", err)
		}
		data.CPUSeries = monitoringPercentSeries(samples)
		data.MemSeries = monitoringMemorySeries(samples)

	case "snapshots":
		list, err := s.Snapshots.List(name)
		if err != nil {
			s.log.Warn("could not list snapshots", "instance", name, "err", err)
		}
		data.Snapshots = list

	case "backups":
		list, err := s.Backups.List(r.Context(), name)
		if err != nil {
			s.log.Warn("could not list backups", "instance", name, "err", err)
		}
		data.Backups = list
		if dests, derr := s.App.DB.ListBackupDestinationsScoped(scopeFrom(r)); derr == nil {
			data.ResticDestinations = dests
		}
		if snaps, serr := s.App.DB.ListResticSnapshotsForInstance(name); serr == nil {
			data.ResticSnapshots = snaps
		}
		if bjobs, jerr := s.App.DB.ListBackupJobsForInstanceScoped(scopeFrom(r), name, 10); jerr == nil {
			data.BackupJobs = bjobs
			data.BackupJobsActive = hasActiveJob(bjobs)
		}

	case "domains", "networking":
		list, err := s.Domains.ListForInstance(r.Context(), name)
		if err != nil {
			s.log.Warn("could not list domains", "instance", name, "err", err)
		}
		data.Domains = list

	case "storage":
		data.Disks = s.attachedDisks(name)

	case "history":
		activity, err := s.App.DB.ListActivityForInstance(name, 100)
		if err != nil {
			s.log.Warn("could not read history", "instance", name, "err", err)
		}
		data.Activity = activity
	}

	if tab == "overview" || tab == "history" {
		if activity, err := s.App.DB.ListActivityForInstance(name, 6); err == nil && len(data.Activity) == 0 {
			data.Activity = activity
		}
	}

	if tab == "overview" {
		data.ConsoleLog, data.ConsoleLogErr = s.consoleTail(name, 40)
		data.ConsoleLog = publicConsoleLines(data.ConsoleLog)
	}

	if tab == "networking" {
		data.Networks = s.networkDevices(name)
		data.PortForwards = s.portForwards(r.Context(), name)
		data.OccupiedPorts = s.Instances.ListOccupiedPorts(r.Context(), data.PublicIP)
		if checkAdminAccess(r) == nil {
			if all, ierr := s.Instances.ListDedicatedIPs(); ierr == nil {
				for _, ip := range all {
					if ip.InstanceName == "" {
						data.AvailableDedicatedIPs = append(data.AvailableDedicatedIPs, ip)
					}
				}
			}
		}
	}

	// Ownership is an administrator concern; tenants never see the picker.
	if checkAdminAccess(r) == nil {
		if users, err := s.App.DB.ListUsers(); err == nil {
			data.Owners = users
		}
	}

	return data, nil
}

func normaliseTab(tab string) string {
	switch tab {
	case "overview", "metrics", "snapshots", "storage", "networking", "domains", "backups", "history", "settings":
		return tab
	default:
		return "overview"
	}
}

func normaliseWindow(window string) string {
	switch window {
	case "hour", "six", "day", "week", "month":
		return window
	default:
		return "hour"
	}
}

// --- lifecycle actions ----------------------------------------------------

func (s *Server) handleInstanceState(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.FormValue("action")
	user := userFrom(r)
	username := usernameOf(user)

	ctx, cancel := operationContext(r)
	defer cancel()
	var err error

	if werr := checkWriteAccess(r); werr != nil {
		err = werr
	} else {
		switch action {
		case "start":
			err = s.Instances.Start(ctx, name)
		case "stop":
			err = s.Instances.Stop(ctx, name)
		case "restart":
			err = s.Instances.Restart(ctx, name)
		case "force-stop":
			err = s.Instances.ForceStop(ctx, name)
		default:
			err = errors.New("unknown action " + action)
		}
	}

	s.App.Activity.Record(username, titleAction(action), name, "", err)

	// HTMX (AJAX) requests get an in-place update — the fresh instance card
	// plus out-of-band swaps for the detail page regions — instead of a
	// redirect that reloads the whole page.
	if isHTMX(r) {
		s.serveInstanceStateFragments(w, r, name, action, err)
		return
	}

	s.finish(w, r, s.InstanceURL(name), err, titleAction(action)+" requested for "+name+".")
}

// serveInstanceStateFragments renders the HTMX response for a lifecycle
// action (start/stop/restart, or a failed delete).
func (s *Server) serveInstanceStateFragments(w http.ResponseWriter, r *http.Request, name, action string, actionErr error) {
	csrf := csrfFrom(r)

	if actionErr != nil {
		// Re-read the instance so buttons and status still refresh; if it is
		// gone entirely there is nothing fresh to render, so swap the flash
		// message only.
		if inst, err := s.Instances.Get(r.Context(), name); err == nil {
			s.renderInstanceState(w, instanceData{
				baseData: baseData{CSRF: csrf, User: userFrom(r), Error: friendlyError(actionErr)},
				Inst:     inst,
			}, name, action)
			return
		}
		if err := s.Renderer.RenderPartial(w, "instance", "flash_oob", instanceData{
			baseData: baseData{CSRF: csrf, User: userFrom(r), Error: friendlyError(actionErr)},
		}); err != nil {
			s.log.Error("render instance flash", "err", err, "instance", name)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	inst, err := s.Instances.Get(r.Context(), name)
	if err != nil {
		if renderErr := s.Renderer.RenderPartial(w, "instance", "flash_oob", instanceData{
			baseData: baseData{CSRF: csrf, User: userFrom(r), Error: friendlyError(err)},
		}); renderErr != nil {
			s.log.Error("render instance flash", "err", renderErr, "instance", name)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	s.renderInstanceState(w, instanceData{
		baseData: baseData{CSRF: csrf, User: userFrom(r), Notice: titleAction(action) + " requested for " + name + "."},
		Inst:     inst,
	}, name, action)
}

// renderInstanceState writes the fresh card plus the detail page out-of-band
// fragments, and notifies client listeners which instance changed so the tab
// panel can refresh itself without a reload.
func (s *Server) renderInstanceState(w http.ResponseWriter, data instanceData, name, action string) {
	if trigger, err := json.Marshal(map[string]map[string]string{
		"instance-updated": {"name": name, "action": action},
	}); err == nil {
		w.Header().Set("HX-Trigger", string(trigger))
	}
	if err := s.Renderer.RenderPartial(w, "instance", "instance_state_response", data); err != nil {
		s.log.Error("render instance state", "err", err, "instance", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// handleInstanceHeader returns fresh out-of-band fragments for the detail
// page. The client polls it after a lifecycle action until slow fields
// (address, uptime) converge. It must never consume the flash cookie, so it
// deliberately avoids newBase and renders with an empty flash.
func (s *Server) handleInstanceHeader(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	inst, err := s.Instances.Get(r.Context(), name)
	if err != nil {
		http.Error(w, friendlyError(err), http.StatusNotFound)
		return
	}

	data := instanceData{
		baseData: baseData{CSRF: csrfFrom(r), User: userFrom(r)},
		Inst:     inst,
	}
	if err := s.Renderer.RenderPartial(w, "instance", "instance_fragments", data); err != nil {
		s.log.Error("render instance header", "err", err, "instance", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *Server) handleInstanceDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.Delete(ctx, name)
	}
	s.App.Activity.Record(username, "Delete instance", name, "", err)

	// HTMX (AJAX) deletes navigate to the list via HX-Redirect without ever
	// re-rendering the now-deleted detail page.
	if isHTMX(r) {
		if err != nil {
			s.serveInstanceStateFragments(w, r, name, "delete", err)
			return
		}
		s.Monitoring.Forget(name)
		s.setFlash(w, "ok", "Deleted "+name+".")
		w.Header().Set("HX-Redirect", "/instances")
		w.WriteHeader(http.StatusOK)
		return
	}

	if err != nil {
		s.fail(w, r, s.InstanceURL(name), err)
		return
	}
	s.Monitoring.Forget(name)

	// Always land on /instances. redirectBack would return to the detail
	// page (the Referer), which no longer exists, and its not-found flash
	// would overwrite this success message.
	s.setFlash(w, "ok", "Deleted "+name+".")
	http.Redirect(w, r, "/instances", http.StatusSeeOther)
}

func (s *Server) handleInstanceRename(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	newName := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	username := usernameOf(userFrom(r))

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.Rename(ctx, name, newName)
	}
	s.App.Activity.Record(username, "Rename instance", name, "to "+newName, err)

	if err != nil {
		s.finish(w, r, s.InstanceURL(name), err, "")
		return
	}

	s.setFlash(w, "ok", "Renamed "+name+" to "+newName+".")
	http.Redirect(w, r, s.InstanceURL(newName)+"?tab=settings", http.StatusSeeOther)
}

func (s *Server) handleInstanceRebuild(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	image := r.FormValue("image")
	username := usernameOf(userFrom(r))

	err := checkWriteAccess(r)
	var job *models.Job
	if err == nil {
		job, err = s.Instances.EnqueueRebuild(username, name, image)
	}
	s.App.Activity.Record(username, "Rebuild instance", name, "from "+image, err)

	if err != nil {
		s.finish(w, r, s.InstanceURL(name)+"?tab=settings", err, "")
		return
	}

	s.setFlash(w, "ok", "Rebuilding "+name+" (job "+job.ID+").")
	http.Redirect(w, r, s.InstanceURL(name), http.StatusSeeOther)
}

func (s *Server) handleInstanceLimits(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))

	limits, detail, err := parseLimits(r)
	if err == nil {
		err = checkWriteAccess(r)
	}
	if err == nil && checkAdminAccess(r) != nil {
		if (limits.CPU != nil && *limits.CPU == 0) || (limits.MemoryMB != nil && *limits.MemoryMB == 0) {
			err = errors.New("only administrators may remove CPU or memory limits")
		}
	}
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.UpdateLimits(ctx, name, limits)
	}
	s.App.Activity.Record(username, "Update limits", name, detail, err)

	s.finish(w, r, s.InstanceURL(name)+"?tab=settings", err, "Resource limits updated.")
}

func (s *Server) handleInstanceNotes(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")

	if err := checkWriteAccess(r); err != nil {
		s.fail(w, r, s.InstanceURL(name)+"?tab=settings", err)
		return
	}

	meta, err := s.App.DB.GetInstanceMeta(name)
	if err != nil {
		s.fail(w, r, s.InstanceURL(name)+"?tab=settings", err)
		return
	}

	meta.Notes = strings.TrimSpace(r.FormValue("notes"))
	err = s.App.DB.SaveInstanceMeta(meta)
	if err != nil {
		s.fail(w, r, s.InstanceURL(name)+"?tab=settings", err)
		return
	}

	s.App.Activity.Record(usernameOf(userFrom(r)), "Update notes", name, "", nil)
	s.succeed(w, r, s.InstanceURL(name)+"?tab=settings", "Notes saved.")
}

// handleInstanceOwner reassigns an instance to another tenant, or makes it
// unowned (visible to administrators only). Ownership is an admin concern.
func (s *Server) handleInstanceOwner(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=settings"

	raw := strings.TrimSpace(r.FormValue("owner_id"))
	ownerID := int64(0)
	var owner *models.User
	err := checkAdminAccess(r)
	if err == nil {
		if raw == "" {
			err = errors.New("choose an owner, or unassigned")
		} else if id, perr := strconv.ParseInt(raw, 10, 64); perr != nil || id < 0 {
			err = errors.New("the selected owner no longer exists")
		} else {
			ownerID = id
		}
	}
	if err == nil && ownerID > 0 {
		owner, err = s.App.DB.GetUser(ownerID)
		if err != nil {
			err = errors.New("the selected owner no longer exists")
		}
	}
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.SetOwner(ctx, name, ownerID)
		if err == nil {
			s.revokeInstanceSessions(name)
		}
	}

	detail := "unassigned"
	if owner != nil {
		detail = "to " + owner.Username
	}
	s.App.Activity.Record(username, "Change instance owner", name, detail, err)

	s.finish(w, r, fallback, err, "Ownership updated.")
}

func (s *Server) handleVolumeAttach(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	volName := strings.ToLower(strings.TrimSpace(r.FormValue("volume_name")))
	mountPath := strings.TrimSpace(r.FormValue("mount_path"))
	sizeGB := atoiDefault(r.FormValue("size_gb"), 10)
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=storage"

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.AttachVolume(ctx, name, volName, mountPath, sizeGB)
	}
	s.App.Activity.Record(username, "Attach volume", name, volName+" at "+mountPath, err)
	s.finish(w, r, fallback, err, "Attached volume "+volName+" at "+mountPath+".")
}

func (s *Server) handleVolumeDetach(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	devName := r.PathValue("dev")
	deleteVol := r.FormValue("delete_volume") == "1"
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=storage"

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.DetachVolume(ctx, name, devName, deleteVol)
	}
	s.App.Activity.Record(username, "Detach volume", name, devName, err)
	s.finish(w, r, fallback, err, "Detached "+devName+".")
}

func (s *Server) handlePortForwardAdd(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	proto := strings.ToLower(strings.TrimSpace(r.FormValue("protocol")))
	if proto == "" {
		proto = "tcp"
	}
	listenPort := strings.TrimSpace(r.FormValue("listen_port"))
	targetPort := strings.TrimSpace(r.FormValue("target_port"))
	description := strings.TrimSpace(r.FormValue("description"))
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=networking"

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.AddPortForward(ctx, name, proto, listenPort, targetPort, description)
	}
	if targetPort == "" {
		targetPort = listenPort
	}
	detail := strings.ToUpper(proto) + " " + listenPort + " -> " + targetPort
	s.App.Activity.Record(username, "Add port forward", name, detail, err)
	s.finish(w, r, fallback, err, "Forwarded "+detail+".")
}

func (s *Server) handlePortForwardDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		id = r.PathValue("dev")
	}
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=networking"

	err := checkWriteAccess(r)
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		err = s.Instances.RemovePortForward(ctx, name, id)
	}
	s.App.Activity.Record(username, "Remove port forward", name, id, err)
	s.finish(w, r, fallback, err, "Removed port forward.")
}

func (s *Server) handleInstanceDedicatedIPAssign(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=networking"

	id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("ip_id")), 10, 64)
	if err != nil || id <= 0 {
		err = errors.New("choose an available dedicated IP")
	}
	if aerr := checkAdminAccess(r); aerr != nil {
		err = aerr
	}

	var updated *models.DedicatedIP
	if err == nil {
		ctx, cancel := operationContext(r)
		defer cancel()
		updated, err = s.Instances.AssignDedicatedIP(ctx, id, name)
	}
	detail := r.FormValue("ip_id")
	notice := "Assigned dedicated IP."
	if updated != nil {
		detail = updated.PublicIP
		notice = "Assigned dedicated IP " + updated.PublicIP + "."
		if !updated.SNAT {
			notice += " (Inbound forwarding active; SNAT unsupported on this host.)"
		}
	}
	s.App.Activity.Record(username, "Assign dedicated IP", name, detail, err)
	s.finish(w, r, fallback, err, notice)
}

func (s *Server) handleInstanceDedicatedIPUnassign(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	username := usernameOf(userFrom(r))
	fallback := s.InstanceURL(name) + "?tab=networking"

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		err = errors.New("invalid dedicated IP")
	}
	if aerr := checkAdminAccess(r); aerr != nil {
		err = aerr
	}

	detail := r.PathValue("id")
	if err == nil {
		existing, gerr := s.App.DB.GetDedicatedIP(id)
		if gerr != nil {
			err = errors.New("dedicated IP not found")
		} else if existing.InstanceName != name {
			err = errors.New("this dedicated IP is not assigned to " + name)
		} else {
			detail = existing.PublicIP
			ctx, cancel := operationContext(r)
			defer cancel()
			_, err = s.Instances.UnassignDedicatedIP(ctx, id)
		}
	}
	s.App.Activity.Record(username, "Unassign dedicated IP", name, detail, err)
	s.finish(w, r, fallback, err, "Unassigned dedicated IP "+detail+".")
}

// InstanceURL builds the canonical instance page path.
func (s *Server) InstanceURL(name string) string { return "/instances/" + name }

// --- errors ---------------------------------------------------------------

// renderError shows a friendly failure page.
func (s *Server) renderError(w http.ResponseWriter, r *http.Request, title, nav string, err error) {
	s.log.Error("page error", "title", title, "path", r.URL.Path, "err", err)

	base := s.newBase(w, r, nav, title)
	base.Error = friendlyError(err)

	// Reuse the dashboard shell so the user always has navigation.
	data := dashboardData{baseData: base, Host: &monitoringHostFallback}
	if renderErr := s.Renderer.Render(w, http.StatusOK, "dashboard", data); renderErr != nil {
		http.Error(w, friendlyError(err), http.StatusInternalServerError)
	}
}

// render writes a page and logs template failures.
func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, status int, data any) {
	if err := s.Renderer.Render(w, status, page, data); err != nil {
		s.log.Error("render failed", "page", page, "err", err)
		if status == http.StatusOK {
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}
}

// finish reports the outcome of a form action and redirects.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, fallback string, err error, okMessage string) {
	if err != nil {
		s.fail(w, r, fallback, err)
		return
	}
	s.succeed(w, r, fallback, okMessage)
}

func titleAction(action string) string {
	switch action {
	case "start":
		return "Start instance"
	case "stop":
		return "Stop instance"
	case "restart":
		return "Reboot instance"
	case "force-stop":
		return "Force stop instance"
	default:
		if action == "" {
			return "Instance action"
		}
		return strings.ToUpper(action[:1]) + action[1:]
	}
}

func usernameOf(user *models.User) string {
	if user == nil {
		return ""
	}
	return user.Username
}

// parseLimits reads the limits form. A blank field leaves that resource
// alone; only an explicit 0 removes a CPU or memory limit. Treating blank as 0
// would let an accidentally cleared field lift a customer's limits.
func parseLimits(r *http.Request) (instances.Limits, string, error) {
	var lim instances.Limits
	var parts []string
	for _, f := range []struct {
		field, unit string
		dst         **int
	}{
		{"cpu", "", &lim.CPU},
		{"memory_mb", "MB", &lim.MemoryMB},
		{"disk_gb", "GB", &lim.DiskGB},
	} {
		raw := strings.TrimSpace(r.FormValue(f.field))
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return lim, "", errors.New(f.field + " must be a whole number")
		}
		*f.dst = &n
		parts = append(parts, f.field+"="+raw+f.unit)
	}
	if len(parts) == 0 {
		return lim, "", errors.New("enter at least one limit to change")
	}
	return lim, strings.Join(parts, " "), nil
}
