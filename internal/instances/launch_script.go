package instances

import (
	"fmt"
	"strings"
)

const (
	settingLaunchScriptEnabled      = "launch_script.enabled"
	settingLaunchScriptScope        = "launch_script.scope"
	settingLaunchScriptRunOnRebuild = "launch_script.run_on_rebuild"
	settingLaunchScriptBody         = "launch_script.body"
)

// Default launch script scope values.
const (
	LaunchScopeAll       = "all"
	LaunchScopeContainer = KindContainer
	LaunchScopeVM        = KindVM
)

// DefaultLaunchScript holds the console-wide default launch script settings.
type DefaultLaunchScript struct {
	Enabled      bool
	Scope        string // all | container | virtual-machine
	RunOnRebuild bool
	Script       string
}

// AppliesTo reports whether the default launch script should run for the given
// instance kind ("container" or "virtual-machine").
func (d DefaultLaunchScript) AppliesTo(kind string) bool {
	if !d.Enabled || strings.TrimSpace(d.Script) == "" {
		return false
	}
	switch d.Scope {
	case "", LaunchScopeAll:
		return true
	case LaunchScopeContainer:
		return kind == KindContainer
	case LaunchScopeVM:
		return kind == KindVM
	default:
		return false
	}
}

// GetDefaultLaunchScript loads the default launch script configuration from SQLite.
func (s *Service) GetDefaultLaunchScript() DefaultLaunchScript {
	if s.app == nil || s.app.DB == nil {
		return DefaultLaunchScript{Scope: LaunchScopeAll}
	}
	scope := strings.TrimSpace(s.app.DB.GetSetting(settingLaunchScriptScope, LaunchScopeAll))
	if scope != LaunchScopeAll && scope != LaunchScopeContainer && scope != LaunchScopeVM {
		scope = LaunchScopeAll
	}
	return DefaultLaunchScript{
		Enabled:      s.app.DB.GetSetting(settingLaunchScriptEnabled, "0") == "1",
		Scope:        scope,
		RunOnRebuild: s.app.DB.GetSetting(settingLaunchScriptRunOnRebuild, "0") == "1",
		Script:       s.app.DB.GetSetting(settingLaunchScriptBody, ""),
	}
}

// SaveDefaultLaunchScript validates and persists the default launch script
// configuration in SQLite so it survives server restarts.
func (s *Service) SaveDefaultLaunchScript(cfg DefaultLaunchScript) error {
	if s.app == nil || s.app.DB == nil {
		return fmt.Errorf("database is not available")
	}
	cfg.Script = strings.ReplaceAll(strings.TrimSpace(cfg.Script), "\r\n", "\n")
	if len(cfg.Script) > maxLaunchScriptBytes {
		return fmt.Errorf("%w: default launch script must be at most %d KB", ErrInvalidSpec, maxLaunchScriptBytes/1024)
	}
	if strings.ContainsRune(cfg.Script, 0) {
		return fmt.Errorf("%w: default launch script may not contain null bytes", ErrInvalidSpec)
	}
	if cfg.Scope == "" {
		cfg.Scope = LaunchScopeAll
	}
	if cfg.Scope != LaunchScopeAll && cfg.Scope != LaunchScopeContainer && cfg.Scope != LaunchScopeVM {
		return fmt.Errorf("%w: invalid scope %q", ErrInvalidSpec, cfg.Scope)
	}

	boolStr := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}

	if err := s.app.DB.SetSetting(settingLaunchScriptEnabled, boolStr(cfg.Enabled)); err != nil {
		return err
	}
	if err := s.app.DB.SetSetting(settingLaunchScriptScope, cfg.Scope); err != nil {
		return err
	}
	if err := s.app.DB.SetSetting(settingLaunchScriptRunOnRebuild, boolStr(cfg.RunOnRebuild)); err != nil {
		return err
	}
	return s.app.DB.SetSetting(settingLaunchScriptBody, cfg.Script)
}
