package web

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/peaceful/cloud-console/internal/backups"
	"github.com/peaceful/cloud-console/internal/domains"
	"github.com/peaceful/cloud-console/internal/incus"
	"github.com/peaceful/cloud-console/internal/instances"
	"github.com/peaceful/cloud-console/internal/models"
	"github.com/peaceful/cloud-console/internal/monitoring"
	"github.com/peaceful/cloud-console/internal/snapshots"
	"github.com/peaceful/cloud-console/internal/sso"
)

// baseData carries the fields every layout-rendered page needs.
type baseData struct {
	Title         string
	Nav           string
	CSRF          string
	Query         string
	User          *models.User
	Version       string
	IncusSocket   string
	InstanceCount int
	Jobs          []models.Job
	// TerminalUser is the account the web console logs into; shown in the UI
	// so the default login is never a surprise.
	TerminalUser string

	Error     string
	Notice    string
	BodyClass string
}

// --- dashboard ------------------------------------------------------------

type dashboardData struct {
	baseData
	Instances []instances.Instance
	Totals    instances.Totals
	Host      *monitoring.Host
	Activity  []models.Activity
	S3Enabled bool
}

// --- instances list -------------------------------------------------------

type instancesData struct {
	baseData
	Instances  []instances.Instance
	Groups     []poolGroup
	Running    int
	Stopped    int
	VMs        int
	Containers int
}

type poolGroup struct {
	Name      string
	Driver    string
	Instances []instances.Instance
}

// --- create wizard --------------------------------------------------------

type createData struct {
	baseData
	Platforms    []platformInfo
	Images       []incus.Image
	Sizes        []Size
	Pools        []poolInfo
	DefaultImage string
	Form         createForm

	// Owners lists the tenants an administrator may create for. It is empty
	// for everyone else.
	Owners []models.User

	// SSHKeys lists the saved keys available to the instance owner. Admins
	// see keys of the owner selected in the "Create on behalf of" field.
	SSHKeys []keyOption

	// DefaultLaunchScript is the console-wide default launch script config.
	DefaultLaunchScript instances.DefaultLaunchScript
}

// keyOption is one saved public key in the create wizard's selector.
type keyOption struct {
	ID          int64
	Label       string
	Fingerprint string
}

// keyOptionsFragmentData is the context for the HTMX-refreshed key selector.
type keyOptionsFragmentData struct {
	SSHKeys []keyOption
	Form    createForm // empty: changing owners clears the previous selection
}

type platformInfo struct {
	ID          string
	Label       string
	Description string
	Count       int
}

type poolInfo struct {
	Name   string
	Driver string
}

type createForm struct {
	Name         string
	Domain       string
	Notes        string
	Platform     string
	Image        string
	Kind         string // container | virtual-machine
	RootPassword string
	SSHKey       string
	SSHKeyID     int64 // saved key chosen from SSHKeys, 0 = none
	LaunchScript string
	Size         string
	StoragePool  string
	CPU          int
	MemoryMB     int
	DiskGB       int
}

// --- instance detail ------------------------------------------------------

type tabItem struct {
	ID    string
	Label string
}

type windowOption struct {
	ID     string
	Label  string
	Active bool
}

type instanceData struct {
	baseData
	Inst *instances.Instance

	Tab    string
	Tabs   []tabItem
	Window string

	Windows []windowOption

	WindowLabel    string
	SampleInterval int
	CPUSeries      monitoring.Series
	MemSeries      monitoring.Series

	Snapshots          []snapshots.Snapshot
	Backups            []backups.Backup
	BackupJobs         []models.Job
	BackupJobsActive   bool
	ResticDestinations []models.BackupDestination
	ResticSnapshots    []models.ResticSnapshot
	Domains            []domains.Record
	Activity           []models.Activity
	Disks              []diskView
	Networks           []networkView
	PortForwards       []portForwardView
	OccupiedPorts      []instances.OccupiedPort
	Images             []incus.Image
	Sizes              []Size

	// Owners lists the accounts an administrator may reassign the instance
	// to. It is empty for everyone else.
	Owners []models.User

	// AvailableDedicatedIPs lists unassigned pool IPs for administrators on
	// the instance Networking tab. Empty for everyone else.
	AvailableDedicatedIPs []models.DedicatedIP

	// ConsoleLog holds the tail of the instance's console output.
	ConsoleLog    []string
	ConsoleLogErr string

	S3Enabled    bool
	S3Bucket     string
	CaddyEnabled bool
	PublicIP     string

	SuggestedSnapshot string
	SuggestedBackup   string
}

type diskView struct {
	Name   string
	Type   string
	Pool   string
	Source string
	Path   string
	Custom bool
}

type portForwardView struct {
	ID           string
	Name         string
	Source       string
	ListenIP     string
	Protocol     string
	ListenPort   string
	TargetPort   string
	TargetIP     string
	InstanceName string
	Description  string
}

type networkView struct {
	Name    string
	Type    string
	Network string
	MAC     string
	State   string
}

func instanceTabs() []tabItem {
	return []tabItem{
		{"overview", "Overview"},
		{"metrics", "Metrics"},
		{"snapshots", "Snapshots"},
		{"storage", "Storage"},
		{"networking", "Networking"},
		{"domains", "Domains"},
		{"backups", "Backups"},
		{"history", "History"},
		{"settings", "Settings"},
	}
}

// settingsTab picks the visible Settings section. Unknown names, and
// admin-only sections requested by anyone else, fall back to the account tab.
func settingsTab(requested string, admin bool) string {
	switch requested {
	case "account", "security":
		return requested
	case "users", "sso", "workspace":
		if admin {
			return requested
		}
	}
	return "account"
}

func windowOptions(active string) []windowOption {
	options := []windowOption{
		{"hour", "1 hour", false},
		{"six", "6 hours", false},
		{"day", "1 day", false},
		{"week", "1 week", false},
		{"month", "1 month", false},
	}
	for i := range options {
		options[i].Active = options[i].ID == active
	}
	return options
}

// windowDuration maps a window key to its length and label.
func windowDuration(key string) (window time.Duration, label string) {
	switch key {
	case "six":
		return 6 * monitoring.WindowHour, "6 hours"
	case "day":
		return monitoring.WindowDay, "24 hours"
	case "week":
		return monitoring.WindowWeek, "7 days"
	case "month":
		return monitoring.WindowMonth, "30 days"
	default:
		return monitoring.WindowHour, "hour"
	}
}

// --- other pages ----------------------------------------------------------

type snapshotsData struct {
	baseData
	Snapshots []snapshots.Snapshot
}

type backupsData struct {
	baseData
	Tab                string
	Backups            []backups.Backup
	ResticDestinations []models.BackupDestination
	ResticSnapshots    []models.ResticSnapshot
	BackupJobs         []models.Job
	BackupJobsActive   bool
	ActiveJobCount     int
	TotalBackups       int
	FilterInstances    []string
	FilterDestinations []string
	S3Enabled          bool
	S3Bucket           string
	TotalBytes         int64
}

// backupsTab picks the visible Backups section; unknown values fall back to
// "backups".
func backupsTab(requested string) string {
	switch requested {
	case "backups", "jobs", "destinations":
		return requested
	default:
		return "backups"
	}
}

// backupJobsData is the context for the live backup-job card. The field names
// match backupsData so the same partial renders in the full page and in the
// HTMX refresh response.
type backupJobsData struct {
	BackupJobs       []models.Job
	BackupJobsActive bool
	ActiveJobCount   int
	CSRF             string
	User             *models.User
}

// instanceBackupJobsData is the context for the per-instance backup progress
// card inside the instance Backups tab. Field names match instanceData so the
// same partial renders in both the tab and the HTMX polling endpoint.
type instanceBackupJobsData struct {
	Inst             *instances.Instance
	BackupJobs       []models.Job
	BackupJobsActive bool
	CSRF             string
	User             *models.User
}

type domainsData struct {
	baseData
	Domains      []domains.Record
	CaddyPreview string
	CaddyEnabled bool
	PublicIP     string
}

type storageData struct {
	baseData
	Host *hostView
}

// hostView is the storage page's view of the host: pools carry the instances
// that live on them.
type hostView struct {
	*monitoring.Host
	Pools []poolView
}

type poolView struct {
	Name      string
	Driver    string
	Used      int64
	Total     int64
	Free      int64
	Instances []instances.Instance
}

type networkInfo struct {
	Name        string
	Type        string
	Managed     string
	Address     string
	UsedBy      int
	Description string
}

type networkingData struct {
	baseData
	Networks      []networkInfo
	Instances     []instances.Instance
	DedicatedIPs  []models.DedicatedIP
	PortForwards  []portForwardView
	OccupiedPorts []instances.OccupiedPort
	PublicIP      string
	CaddyEnabled  bool
	CaddyPath     string
	CaddyAdmin    string
}

type launchScriptData struct {
	baseData
	Config instances.DefaultLaunchScript
}

type activityData struct {
	baseData
	Activity []models.Activity
	Total    int
	Page     int
	Pages    int
	Limit    int

	// Jobs shadows baseData.Jobs so the activity page can show a longer history.
	Jobs []models.Job
}

// --- SSH keys -------------------------------------------------------------

// sshKeysData is the key-management page. PrivateKey is populated only in the
// response that immediately follows a generation, and is never stored.
type sshKeysData struct {
	baseData
	Keys           []models.SSHKey
	PrivateKey     string
	PrivateKeyName string
	Notice         string
}

// sshKeysFragmentData is the HTMX context for key create/generate/rename/delete.
// Every response re-renders the whole card body, so a previously revealed
// private key disappears as soon as any other key action is performed.
type sshKeysFragmentData struct {
	CSRF           string
	User           *models.User
	Keys           []models.SSHKey
	Error          string
	Notice         string
	PrivateKey     string
	PrivateKeyName string
}

type settingsData struct {
	baseData
	// Tab is the settings section shown on load (see settingsTab).
	Tab     string
	Host    *monitoring.Host
	Users   []models.User
	Preview string

	// Usage maps a user id to the number of instances that user owns.
	Usage map[int64]int

	S3Configured      bool
	S3Bucket          string
	S3Endpoint        string
	S3Region          string
	S3Prefix          string
	S3AccessKeyMasked string

	CaddyEnabled   bool
	CaddyPath      string
	CaddyAdmin     string
	CaddyReloadCmd string
	CaddyPreview   string

	SessionCount int
	SessionTTL   int

	// Sessions lists the signed-in user's own browsers.
	Sessions []sessionView

	// APITokens lists the signed-in user's REST API / MCP bearer tokens.
	// NewAPIToken is set only once, in the response that creates a token.
	APITokens   []models.APIToken
	NewAPIToken string
	BaseURL     string

	// Two-factor state for the signed-in user, plus a pending setup secret
	// shown once right after generation.
	TOTPEnabled     bool
	TOTPSetupSecret string
	TOTPSetupURL    string
	TOTPSetupQR     string // data-URI PNG of the setup URL, for scanning

	// RecoveryLeft counts unused recovery codes; RecoveryCodes is set only in
	// the response that generates them, the one time they can be read.
	RecoveryLeft  int
	RecoveryCodes []string

	MetricsInterval  int
	MetricsRetention int
	JobWorkers       int

	IncusProject string
	RunningCount int

	// SSO providers for the Settings card, plus each user's linked
	// identities (user id → provider names) for the users list.
	Providers []sso.ProviderView
	Links     map[int64][]string

	// Enabled providers the signed-in user may link to their own account,
	// and which of them are already linked (provider id → true).
	LinkProviders []sso.ProviderView
	MyLinks       map[int64]bool

	// SSOKeySet reports whether CONSOLE_SSO_KEY is configured, gating the
	// client-secret field in the provider form.
	SSOKeySet bool
}

type jobsData struct {
	Jobs []models.Job
}

// usersFragmentData is the HTMX context for the console-users list: the
// rows, the flash message and the user count travel together so one response
// refreshes the whole card without a reload.
type usersFragmentData struct {
	CSRF   string
	User   *models.User
	Users  []models.User
	Usage  map[int64]int
	Links  map[int64][]string
	Error  string
	Notice string
}

// ssoFragmentData is the HTMX context for the sign-in-methods card: the
// provider list plus an out-of-band flash.
type ssoFragmentData struct {
	CSRF      string
	User      *models.User
	Providers []sso.ProviderView
	SSOKeySet bool
	Error     string
	Notice    string
}

// totpFragmentData is the HTMX context for the two-factor card.
// sessionView is one entry of the "Signed-in devices" card.
type sessionView struct {
	ID        string
	IP        string
	Device    string
	CreatedAt time.Time
	ExpiresAt time.Time
	Current   bool
}

type sessionsFragmentData struct {
	CSRF     string
	Error    string
	Notice   string
	Sessions []sessionView
}

type totpFragmentData struct {
	CSRF   string
	Error  string
	Notice string

	TOTPEnabled     bool
	TOTPSetupSecret string
	TOTPSetupURL    string
	TOTPSetupQR     string

	RecoveryLeft  int
	RecoveryCodes []string
}

type loginData struct {
	Title    string
	CSRF     string
	Error    string
	Notice   string
	Next     string
	Username string

	// Enabled SSO providers, rendered as sign-in buttons.
	Providers []sso.ProviderView
}

// totpData is the second login step: the password was correct and the user
// proves possession of the authenticator app.
type totpData struct {
	Title     string
	CSRF      string
	Error     string
	Notice    string
	Challenge string
	Username  string
	Next      string
}

// --- size catalog ---------------------------------------------------------

// Size is a preset plan shown in the create wizard.
type Size struct {
	ID       string
	Label    string
	CPU      int
	MemoryMB int
	DiskGB   int
}

// MemoryBytes returns the plan's memory in bytes.
func (s Size) MemoryBytes() int64 { return int64(s.MemoryMB) << 20 }

// Value is the composite form value submitted by the wizard.
func (s Size) Value() string {
	return fmt.Sprintf("%d|%d|%d", s.CPU, s.MemoryMB, s.DiskGB)
}

// DefaultSizes mirrors the small, predictable plan list from the V1 plan.
func DefaultSizes() []Size {
	return []Size{
		{ID: "nano", Label: "Nano — smallest", CPU: 1, MemoryMB: 512, DiskGB: 10},
		{ID: "micro", Label: "Micro — small site", CPU: 1, MemoryMB: 1024, DiskGB: 20},
		{ID: "small", Label: "Small — most sites", CPU: 2, MemoryMB: 2048, DiskGB: 40},
		{ID: "medium", Label: "Medium — WordPress", CPU: 2, MemoryMB: 4096, DiskGB: 60},
		{ID: "large", Label: "Large — busy app", CPU: 4, MemoryMB: 8192, DiskGB: 120},
		{ID: "xlarge", Label: "Extra large", CPU: 8, MemoryMB: 16384, DiskGB: 240},
	}
}

// ParseSizeValue decodes "cpu|memMB|diskGB".
func ParseSizeValue(value string) (cpu, memoryMB, diskGB int, ok bool) {
	parts := strings.Split(value, "|")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}

	cpu, err1 := strconv.Atoi(parts[0])
	memoryMB, err2 := strconv.Atoi(parts[1])
	diskGB, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return cpu, memoryMB, diskGB, true
}
