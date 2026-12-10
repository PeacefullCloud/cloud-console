package instances

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		in      string
		want    PortRange
		wantErr bool
	}{
		{"21", PortRange{21, 21}, false},
		{"56", PortRange{56, 56}, false},
		{"50000-50019", PortRange{50000, 50019}, false},
		{" 1 - 65535 ", PortRange{1, 65535}, false},
		{"", PortRange{}, true},
		{"0", PortRange{}, true},
		{"65536", PortRange{}, true},
		{"50019-50000", PortRange{}, true},
		{"100-100", PortRange{}, true},
		{"abc", PortRange{}, true},
		{"10-20-30", PortRange{}, true},
	}
	for _, tc := range tests {
		got, err := ParsePortSpec(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParsePortSpec(%q) = %v, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParsePortSpec(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParsePortSpec(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestRangesOverlap(t *testing.T) {
	if !RangesOverlap(PortRange{21, 21}, PortRange{21, 21}) {
		t.Error("identical single ports should overlap")
	}
	if !RangesOverlap(PortRange{50010, 50010}, PortRange{50000, 50019}) {
		t.Error("port inside range should overlap")
	}
	if !RangesOverlap(PortRange{49990, 50005}, PortRange{50000, 50019}) {
		t.Error("partially overlapping ranges should overlap")
	}
	if RangesOverlap(PortRange{50000, 50019}, PortRange{50020, 50030}) {
		t.Error("adjacent ranges should not overlap")
	}
}

func TestReadHostListeningPorts(t *testing.T) {
	dir := t.TempDir()
	// 0.0.0.0:22 (00000000:0016) state 0A (LISTEN) -> occupied
	// 127.0.0.1:8080 (0100007F:1F90) state 0A (LISTEN) -> loopback, ignored
	// 94.130.137.116:80 (7489825E:0050) state 0A (LISTEN) -> public IP, occupied
	// 0.0.0.0:9999 state 01 (ESTABLISHED) -> ignored
	tcpData := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002
   2: 7489825E:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003
   3: 00000000:270F 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 1004
`
	// [::]:443 (00000000000000000000000000000000:01BB) state 07 (UDP UNCONN) -> occupied
	udp6Data := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001
`
	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcpData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "udp6"), []byte(udp6Data), 0o600); err != nil {
		t.Fatal(err)
	}

	got := readHostListeningPorts(dir, "94.130.137.116")
	found := map[string]bool{}
	for _, o := range got {
		found[o.Protocol+":"+o.Port] = true
	}
	for _, want := range []string{"tcp:22", "tcp:80", "udp:443"} {
		if !found[want] {
			t.Errorf("expected %s to be detected as occupied, got %+v", want, got)
		}
	}
	if found["tcp:8080"] {
		t.Error("loopback tcp:8080 should not be flagged as public port conflict")
	}
	if found["tcp:9999"] {
		t.Error("established connection tcp:9999 should not be flagged as listener")
	}
}

func TestParseExternalNftDNAT(t *testing.T) {
	sample := []byte(`{
		"nftables": [
			{"rule": {
				"table": "ftps_forward",
				"chain": "prerouting",
				"expr": [
					{"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "94.130.137.116"}},
					{"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 2121}},
					{"dnat": {"addr": "10.10.0.186", "port": 2121}}
				]
			}},
			{"rule": {
				"table": "ftps_forward",
				"chain": "prerouting",
				"expr": [
					{"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "94.130.137.116"}},
					{"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"range": [50000, 50019]}}},
					{"dnat": {"addr": "10.10.0.186", "port": {"range": [50000, 50019]}}}
				]
			}},
			{"rule": {
				"table": "incus",
				"chain": "fwdprert.incusbr0",
				"expr": [
					{"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "94.130.137.116"}},
					{"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 21}},
					{"dnat": {"addr": "10.10.0.10", "port": 21}}
				]
			}}
		]
	}`)

	got := parseExternalNftDNAT(sample, "94.130.137.116")
	if len(got) != 2 {
		t.Fatalf("expected 2 external nftables rules (incus table ignored), got %d: %+v", len(got), got)
	}
	if got[0].Protocol != "tcp" || got[0].Port != "2121" || got[0].Range != (PortRange{2121, 2121}) {
		t.Errorf("unexpected first rule: %+v", got[0])
	}
	if got[1].Protocol != "tcp" || got[1].Port != "50000-50019" || got[1].Range != (PortRange{50000, 50019}) {
		t.Errorf("unexpected second rule: %+v", got[1])
	}
}

func TestPortForwardDescRoundTrip(t *testing.T) {
	if got := formatPortForwardDesc("ishan-sftp-litellm", "FTPS control"); got != "ishan-sftp-litellm | FTPS control" {
		t.Fatalf("unexpected formatted desc: %q", got)
	}
	inst, label := parsePortForwardDesc("ishan-sftp-litellm | FTPS control")
	if inst != "ishan-sftp-litellm" || label != "FTPS control" {
		t.Fatalf("got (%q, %q)", inst, label)
	}
	inst, label = parsePortForwardDesc("web-1")
	if inst != "web-1" || label != "" {
		t.Fatalf("got (%q, %q)", inst, label)
	}
}
