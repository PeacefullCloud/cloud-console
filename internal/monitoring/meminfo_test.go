package monitoring

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	incusapi "github.com/lxc/incus/v6/shared/api"
)

const sampleVMProcMeminfo = `MemTotal:        3994624 kB
MemFree:          368348 kB
MemAvailable:    1490840 kB
Buffers:           33948 kB
Cached:          1296880 kB
SwapCached:         2484 kB
Active:          2141376 kB
Inactive:        1084824 kB
`

func TestParseMeminfoUsesMemAvailable(t *testing.T) {
	total, used, ok := ParseMeminfo(sampleVMProcMeminfo)
	if !ok {
		t.Fatal("ParseMeminfo returned ok=false")
	}
	wantTotal := int64(3994624) * 1024
	wantUsed := int64(3994624-1490840) * 1024
	if total != wantTotal {
		t.Errorf("total = %d, want %d", total, wantTotal)
	}
	if used != wantUsed {
		t.Errorf("used = %d, want %d", used, wantUsed)
	}
}

func TestParseMeminfoFallbackWithoutMemAvailable(t *testing.T) {
	raw := `MemTotal:        4000000 kB
MemFree:          500000 kB
Buffers:          100000 kB
Cached:           900000 kB
SReclaimable:     100000 kB
`
	total, used, ok := ParseMeminfo(raw)
	if !ok {
		t.Fatal("ParseMeminfo returned ok=false")
	}
	wantTotal := int64(4000000) * 1024
	wantUsed := int64(4000000-500000-100000-900000-100000) * 1024
	if total != wantTotal || used != wantUsed {
		t.Errorf("got (%d, %d), want (%d, %d)", total, used, wantTotal, wantUsed)
	}
}

func TestParseMeminfoEdgeCases(t *testing.T) {
	if _, _, ok := ParseMeminfo(""); ok {
		t.Error("empty input should fail")
	}
	if _, _, ok := ParseMeminfo("MemFree: 100 kB\n"); ok {
		t.Error("missing MemTotal should fail")
	}
	_, used, ok := ParseMeminfo("MemTotal: 1000 kB\nMemAvailable: 1200 kB\n")
	if !ok || used != 0 {
		t.Errorf("used should clamp to 0, got used=%d ok=%v", used, ok)
	}
}

func TestEffectiveMemoryUsed(t *testing.T) {
	vmInst := incusapi.Instance{Type: "virtual-machine"}
	state := &incusapi.InstanceState{
		Memory: incusapi.InstanceStateMemory{
			Total: 3994624 * 1024,
			Usage: 3699380224, // includes buff/cache
		},
	}

	used, total := EffectiveMemoryUsed(vmInst, state, sampleVMProcMeminfo)
	wantUsed := int64(3994624-1490840) * 1024
	if used != wantUsed {
		t.Errorf("VM used = %d, want %d", used, wantUsed)
	}
	if total != state.Memory.Total {
		t.Errorf("VM total = %d, want %d", total, state.Memory.Total)
	}

	// Fallback when meminfo probe failed or is empty.
	usedFallback, _ := EffectiveMemoryUsed(vmInst, state, "")
	if usedFallback != state.Memory.Usage {
		t.Errorf("fallback used = %d, want %d", usedFallback, state.Memory.Usage)
	}

	// Container with LXCFS-scoped /proc/meminfo uses guest MemAvailable.
	ctInst := incusapi.Instance{Type: "container"}
	usedCT, _ := EffectiveMemoryUsed(ctInst, state, sampleVMProcMeminfo)
	if usedCT != wantUsed {
		t.Errorf("scoped container used = %d, want %d", usedCT, wantUsed)
	}

	// Container without LXCFS (showing 64 GiB host RAM while limit is ~3.8 GiB)
	// must ignore host /proc/meminfo and fall back to Incus cgroup usage.
	hostMeminfo := "MemTotal: 67108864 kB\nMemAvailable: 50000000 kB\n"
	usedUnscoped, _ := EffectiveMemoryUsed(ctInst, state, hostMeminfo)
	if usedUnscoped != state.Memory.Usage {
		t.Errorf("unscoped container used = %d, want fallback %d", usedUnscoped, state.Memory.Usage)
	}
}

func TestCollectGuestMeminfoSkipsStoppedAndHandlesErrors(t *testing.T) {
	var calls atomic.Int32
	svc := &Service{
		readMeminfo: func(ctx context.Context, name string) (string, error) {
			calls.Add(1)
			switch name {
			case "ok-vm":
				return sampleVMProcMeminfo, nil
			case "err-vm":
				return "", errors.New("agent not running")
			case "slow-vm":
				<-ctx.Done()
				return "", ctx.Err()
			default:
				return "", nil
			}
		},
	}

	fulls := []incusapi.InstanceFull{
		{Instance: incusapi.Instance{Name: "ok-vm"}, State: &incusapi.InstanceState{StatusCode: incusapi.Running}},
		{Instance: incusapi.Instance{Name: "err-vm"}, State: &incusapi.InstanceState{StatusCode: incusapi.Running}},
		{Instance: incusapi.Instance{Name: "stopped-vm"}, State: &incusapi.InstanceState{StatusCode: incusapi.Stopped}},
		{Instance: incusapi.Instance{Name: "nil-state"}},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := svc.collectGuestMeminfo(ctx, fulls)

	if calls.Load() != 2 {
		t.Errorf("probe calls = %d, want 2 (only running instances)", calls.Load())
	}
	if got["ok-vm"] != sampleVMProcMeminfo {
		t.Errorf("missing ok-vm meminfo")
	}
	if _, exists := got["err-vm"]; exists {
		t.Errorf("err-vm should not have an entry")
	}
	if _, exists := got["stopped-vm"]; exists {
		t.Errorf("stopped-vm should not have been probed")
	}
}
