package caddy

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/peaceful/cloud-console/internal/config"
)

func TestDefaultCaddyReloadDoesNotIncludeLiteralQuotes(t *testing.T) {
	// Put a fake "caddy" script earlier on PATH that verifies --config receives
	// the exact unquoted path (even when the path contains spaces).
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(dir, "dir with spaces")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "Caddyfile")
	argsFile := filepath.Join(dir, "args.txt")

	fakeCaddy := filepath.Join(binDir, "caddy")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\n"
	if err := os.WriteFile(fakeCaddy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	m := New(&config.Config{CaddyConfigPath: cfgPath}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := m.reload(context.Background(), ""); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	gotBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "reload\n--config\n" + cfgPath + "\n--adapter\ncaddyfile\n"
	if string(gotBytes) != want {
		t.Fatalf("caddy args =\n%q\nwant:\n%q", string(gotBytes), want)
	}
}
