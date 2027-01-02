package sysinfo_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/internal/sysinfo"
)

var errNotFound = errors.New("not found")

type fakeProbe struct {
	files         map[string]string
	cmdOutput     string
	cmdErr        error
	daemonVersion string
}

func (f fakeProbe) ReadFile(path string) (string, error) {
	val, ok := f.files[path]
	if !ok {
		return "", errNotFound
	}

	return val, nil
}

func (f fakeProbe) Glob(pattern string) ([]string, error) {
	var matches []string

	for path := range f.files {
		ok, err := filepath.Match(pattern, path)
		if err != nil {
			return nil, err
		}

		if ok {
			matches = append(matches, path)
		}
	}

	return matches, nil
}

func (f fakeProbe) RunCommand(_ context.Context, _ string, _ ...string) (string, error) {
	if f.cmdErr != nil {
		return "", f.cmdErr
	}

	return f.cmdOutput, nil
}

func (f fakeProbe) DaemonVersion() string {
	return f.daemonVersion
}

func TestCollectComponentsBlueField2(t *testing.T) {
	t.Parallel()

	probe := fakeProbe{
		files: map[string]string{
			"/etc/os-release":            "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.5 LTS\"\n",
			"/proc/sys/kernel/osrelease": "6.8.0-1037-bluefield-64k\n",
			"/etc/mlnx-release":          "bf-bundle-3.6.1-20_26.11_ubuntu-24.04_64k_prod\n",
			"/var/lib/dpkg/status": "Package: bf-release\nStatus: install ok installed\nVersion: 4.17.1\n\n" +
				"Package: doca-sdk-common\nStatus: install ok installed\nVersion: 3.6.1007-1\n\n" +
				"Package: mlnx-ofed-kernel-modules\nStatus: install ok installed\nVersion: 2610.0.77-1.kver.6.8.0-1037-bluefield-64k\n\n" +
				"Package: doca-openvswitch-switch\nStatus: install ok installed\nVersion: 3.6.1000-1+mwan12\n\n",
			"/sys/class/infiniband/mlx5_2/fw_ver": "24.51.2014\n",
		},
		cmdOutput: "ovs-vswitchd (Open vSwitch) 3.6.1000 (goodkind.io/mwan patch 3.6.1000-1+mwan12)\n" +
			"RELEASE 26.10-based-3.3.6\n" +
			"DPDK 26.07.0\n" +
			"DOCA 3.6.1007\n",
		cmdErr:        nil,
		daemonVersion: "c5fd333+0123456789ab",
	}

	got := sysinfo.CollectComponents(t.Context(), probe)
	if len(got) != 10 {
		t.Fatalf("CollectComponents returned %d components, want 10: %+v", len(got), got)
	}

	byName := make(map[string]string, len(got))
	for _, comp := range got {
		byName[comp.Name] = comp.Version
	}

	want := map[string]string{
		"Operating system":           "Ubuntu 24.04.5 LTS",
		"Linux kernel":               "6.8.0-1037-bluefield-64k",
		"BlueField bundle":           "4.17.1 (bf-bundle-3.6.1-20_26.11_ubuntu-24.04_64k_prod)",
		"DOCA runtime and SDK":       "3.6.1007-1",
		"Mellanox OFED drivers":      "2610.0.77-1.kver.6.8.0-1037-bluefield-64k",
		"DPDK":                       "26.07.0",
		"Open vSwitch package":       "3.6.1000-1+mwan12",
		"Upstream Open vSwitch base": "26.10-based-3.3.6",
		"mwan-daemon":                "c5fd333+0123456789ab",
		"NIC firmware":               "24.51.2014",
	}

	for name, wantVer := range want {
		if byName[name] != wantVer {
			t.Errorf("component %q version = %q, want %q", name, byName[name], wantVer)
		}
	}
}

func TestCollectComponentsGenericLinux(t *testing.T) {
	t.Parallel()

	probe := fakeProbe{
		files: map[string]string{
			"/etc/os-release":            "PRETTY_NAME=\"Debian GNU/Linux 12\"\n",
			"/proc/sys/kernel/osrelease": "6.6.0-amd64\n",
		},
		cmdOutput:     "",
		cmdErr:        errNotFound,
		daemonVersion: "dev+abcdef012345",
	}

	got := sysinfo.CollectComponents(t.Context(), probe)
	if len(got) != 3 {
		t.Fatalf("CollectComponents returned %d components, want 3: %+v", len(got), got)
	}
}
