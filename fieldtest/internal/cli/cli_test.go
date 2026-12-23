package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/cli"
	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/result"
)

type fakeExecutor struct {
	runs        []result.Run
	proveReport result.ProveReport
	restored    bool
}

func (f *fakeExecutor) Run(
	_ context.Context,
	_ []harness.Test,
	_ lab.Config,
	_ harness.RunOptions,
) ([]result.Run, error) {
	return f.runs, nil
}

func (f *fakeExecutor) Prove(
	_ context.Context,
	_ harness.Test,
	_ lab.Config,
	_ harness.RunOptions,
) (result.ProveReport, error) {
	return f.proveReport, nil
}

func (f *fakeExecutor) Restore(_ context.Context, _ lab.Config) error {
	f.restored = true

	return nil
}

func writeValidLabConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lab.json")
	content := `{
  "gateway": {
    "grpc_address": "192.0.2.10:50051",
    "management_interface": "ens1f1",
    "network_config_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "expected_translated_ipv4": "203.0.113.10",
    "capabilities": ["openflow-dataplane"],
    "ports": [{"name": "p0", "speed_mbps": 25000}]
  },
  "load_host": {
    "probe": {
      "namespace": "probe",
      "interface": "nic0",
      "speed_mbps": 25000,
      "ipv4": "10.0.0.2",
      "ipv6": "fd00:10::2",
      "translated_ipv6": "2001:db8:10:e9fe::2"
    },
    "isp": {
      "namespace": "isp",
      "interface": "nic1",
      "speed_mbps": 25000,
      "ipv4": "198.51.100.2",
      "ipv6": "2001:db8:20::2"
    },
    "test_route": {
      "namespace": "probe",
      "prefix": "198.51.100.128/32",
      "gateway": "10.0.0.1",
      "interface": "nic0"
    }
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write lab.json: %v", err)
	}

	return path
}

func sampleTests() []harness.Test {
	return []harness.Test{
		{
			Group:    "changes",
			ID:       "clean-restart",
			Summary:  "Restart mwan-daemon.",
			Requires: []lab.Capability{lab.OpenFlowDataplane},
			MTUs:     []int{1500, 1600},
			Catches:  []fault.Fault{fault.DropPackets(5), fault.RemoveRoute()},
			Run:      func(_ *harness.T) {},
		},
	}
}

func TestListAndDescribeCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	code := cli.RunProcess([]string{"mwan-fieldtest", "list"}, &out, &errOut, sampleTests(), nil)
	if code != 0 {
		t.Fatalf("list exit code = %d, stderr=%s", code, errOut.String())
	}

	if !strings.Contains(out.String(), "clean-restart") {
		t.Fatalf("list output missing clean-restart: %s", out.String())
	}

	out.Reset()
	code = cli.RunProcess(
		[]string{"mwan-fieldtest", "describe", "changes", "clean-restart", "--json"},
		&out,
		&errOut,
		sampleTests(),
		nil,
	)
	if code != 0 {
		t.Fatalf("describe exit code = %d, stderr=%s", code, errOut.String())
	}

	var decoded []map[string]any
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("describe json unmarshal: %v", err)
	}

	if len(decoded) != 1 || decoded[0]["id"] != "clean-restart" {
		t.Fatalf("unexpected describe json: %v", decoded)
	}
}

func TestRunProveAndRestoreCommands(t *testing.T) {
	cfgPath := writeValidLabConfig(t)
	exec := &fakeExecutor{
		runs: []result.Run{
			{
				Group:   "changes",
				ID:      "clean-restart",
				State:   result.StateMeasured,
				Verdict: result.VerdictPass,
			},
		},
		proveReport: result.ProveReport{
			Group:  "changes",
			ID:     "clean-restart",
			Passed: true,
		},
	}

	var out, errOut bytes.Buffer
	code := cli.RunProcess(
		[]string{"mwan-fieldtest", "run", "changes", "clean-restart", "--config", cfgPath},
		&out,
		&errOut,
		sampleTests(),
		exec,
	)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr=%s", code, errOut.String())
	}

	out.Reset()
	code = cli.RunProcess(
		[]string{"mwan-fieldtest", "prove", "changes", "clean-restart", "--config", cfgPath},
		&out,
		&errOut,
		sampleTests(),
		exec,
	)
	if code != 0 {
		t.Fatalf("prove exit code = %d, stderr=%s", code, errOut.String())
	}

	out.Reset()
	code = cli.RunProcess(
		[]string{"mwan-fieldtest", "restore", "--config", cfgPath},
		&out,
		&errOut,
		sampleTests(),
		exec,
	)
	if code != 0 || !exec.restored {
		t.Fatalf(
			"restore exit code = %d restored=%t stderr=%s",
			code,
			exec.restored,
			errOut.String(),
		)
	}

	out.Reset()
	errOut.Reset()
	code = cli.RunProcess(
		[]string{"mwan-fieldtest", "run", "changes", "clean-restart"},
		&out,
		&errOut,
		sampleTests(),
		exec,
	)
	if code == 0 {
		t.Fatal("expected non-zero exit code when --config is omitted")
	}
}
