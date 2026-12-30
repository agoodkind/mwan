package install_test

import (
	"bytes"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/install"
)

func TestRoles(t *testing.T) {
	t.Parallel()

	roles := install.Roles()
	want := []install.Role{install.RoleWAN}
	if !slices.Equal(roles, want) {
		t.Fatalf("Roles() = %v, want %v", roles, want)
	}
}

func TestFor(t *testing.T) {
	t.Parallel()

	spec, ok := install.For(install.RoleWAN)
	if !ok {
		t.Fatalf("For(%q) reported ok=false, want true", install.RoleWAN)
	}

	if !spec.Schema {
		t.Fatalf("For(%q).Schema = false, want true", install.RoleWAN)
	}

	wantFiles := []install.File{
		{
			Embedded: "mwan-daemon.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "mwan-daemon.service"),
		},
		{
			Embedded: "mwan-link-setup.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "mwan-link-setup.service"),
		},
		{
			Embedded: "mwan-monitoring.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "mwan-monitoring.service"),
		},
		{
			Embedded: "mwan-monitoring-summary.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "mwan-monitoring-summary.service"),
		},
		{
			Embedded: "mwan-monitoring-summary.timer",
			Dest:     filepath.Join(install.SystemdUnitDir, "mwan-monitoring-summary.timer"),
		},
		{
			Embedded: "rousette.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "rousette.service"),
		},
		{
			Embedded: "nghttpx-wanconfig.service",
			Dest:     filepath.Join(install.SystemdUnitDir, "nghttpx-wanconfig.service"),
		},
		{
			Embedded: "99-quiet-console.conf",
			Dest:     filepath.Join(install.SysctlDir, "99-quiet-console.conf"),
		},
		{
			Embedded: "41-mwan-sf.conf",
			Dest:     filepath.Join(install.NetworkManagerConfDir, "41-mwan-sf.conf"),
		},
	}
	if !slices.Equal(spec.Files, wantFiles) {
		t.Fatalf("For(%q).Files = %+v, want %+v", install.RoleWAN, spec.Files, wantFiles)
	}

	wantEnable := []string{
		"mwan-daemon.service",
		"mwan-link-setup.service",
		"mwan-monitoring.service",
		"mwan-monitoring-summary.timer",
		"rousette.service",
		"nghttpx-wanconfig.service",
	}
	if !slices.Equal(spec.Enable, wantEnable) {
		t.Fatalf("For(%q).Enable = %v, want %v", install.RoleWAN, spec.Enable, wantEnable)
	}

	if _, unknownOK := install.For(install.Role("unknown")); unknownOK {
		t.Fatalf("For(%q) reported ok=true, want false", "unknown")
	}
}

func TestRead(t *testing.T) {
	t.Parallel()

	spec, ok := install.For(install.RoleWAN)
	if !ok {
		t.Fatalf("For(%q) reported ok=false, want true", install.RoleWAN)
	}

	for _, file := range spec.Files {
		content, err := install.Read(file.Embedded)
		if err != nil {
			t.Fatalf("Read(%q) returned unexpected error: %v", file.Embedded, err)
		}

		if len(bytes.TrimSpace(content)) == 0 {
			t.Fatalf("Read(%q) returned empty content", file.Embedded)
		}
	}

	nmConf, nmErr := install.Read("41-mwan-sf.conf")
	if nmErr != nil {
		t.Fatalf("Read(%q) returned unexpected error: %v", "41-mwan-sf.conf", nmErr)
	}

	if !strings.Contains(string(nmConf), "unmanaged-devices+=driver:mlx5_core.sf") {
		t.Fatalf(
			"41-mwan-sf.conf missing mlx5_core.sf unmanaged-devices directive: %q",
			string(nmConf),
		)
	}

	_, err := install.Read("does-not-exist.service")
	if err == nil {
		t.Fatal("Read(missing) returned nil error, want fs.ErrNotExist")
	}

	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Read(missing) error = %v, want fs.ErrNotExist", err)
	}
}

func TestNACMPolicy(t *testing.T) {
	t.Parallel()

	policy, err := install.NACMPolicy()
	if err != nil {
		t.Fatalf("NACMPolicy() returned unexpected error: %v", err)
	}

	if !strings.Contains(string(policy), "urn:ietf:params:xml:ns:yang:ietf-netconf-acm") {
		t.Fatalf("NACMPolicy() missing NACM XML namespace")
	}
}

func TestSysrepoImports(t *testing.T) {
	t.Parallel()

	spec, ok := install.For(install.RoleWAN)
	if !ok {
		t.Fatalf("For(%q) reported ok=false, want true", install.RoleWAN)
	}

	policy, err := install.NACMPolicy()
	if err != nil {
		t.Fatalf("NACMPolicy() returned unexpected error: %v", err)
	}

	imports := spec.SysrepoImports(policy)
	if len(imports) != 2 {
		t.Fatalf("len(SysrepoImports) = %d, want 2", len(imports))
	}

	wantDatastores := []install.Datastore{
		install.DatastoreStartup,
		install.DatastoreRunning,
	}
	for i, wantDS := range wantDatastores {
		got := imports[i]
		if got.Datastore != wantDS {
			t.Fatalf("imports[%d].Datastore = %q, want %q", i, got.Datastore, wantDS)
		}

		if got.Module != install.NACMModule {
			t.Fatalf("imports[%d].Module = %q, want %q", i, got.Module, install.NACMModule)
		}

		if !bytes.Equal(got.Content, policy) {
			t.Fatalf("imports[%d].Content did not match NACMPolicy()", i)
		}
	}

	noSchema := install.Spec{Schema: false}
	if got := noSchema.SysrepoImports(policy); got != nil {
		t.Fatalf("Spec{Schema: false}.SysrepoImports() = %+v, want nil", got)
	}
}

func TestUnits(t *testing.T) {
	t.Parallel()

	spec, ok := install.For(install.RoleWAN)
	if !ok {
		t.Fatalf("For(%q) reported ok=false, want true", install.RoleWAN)
	}

	units, err := spec.Units()
	if err != nil {
		t.Fatalf("Units() returned unexpected error: %v", err)
	}

	byName := make(map[string]install.Unit, len(units))
	for _, unit := range units {
		byName[unit.Name] = unit
	}

	for _, unitName := range []string{"mwan-daemon.service", "mwan-link-setup.service"} {
		unit, found := byName[unitName]
		if !found {
			t.Fatalf("Units() missing %q", unitName)
		}

		if !unit.Enabled || !unit.Active {
			t.Fatalf(
				"unit %q has Enabled=%v Active=%v, want Enabled=true Active=true",
				unitName,
				unit.Enabled,
				unit.Active,
			)
		}

		content, readErr := install.Read(unitName)
		if readErr != nil {
			t.Fatalf("Read(%q) returned unexpected error: %v", unitName, readErr)
		}

		execLine := findExecStart(string(content))
		wantPrefix := "ExecStart=" + install.BinaryPath + " "
		if !strings.HasPrefix(execLine, wantPrefix) {
			t.Fatalf("unit %q ExecStart line = %q, want prefix %q", unitName, execLine, wantPrefix)
		}
	}

	monitoringUnit, found := byName["mwan-monitoring.service"]
	if !found {
		t.Fatal("Units() missing mwan-monitoring.service")
	}

	if !monitoringUnit.Enabled || !monitoringUnit.Active {
		t.Fatalf(
			"unit %q has Enabled=%v Active=%v, want Enabled=true Active=true",
			"mwan-monitoring.service",
			monitoringUnit.Enabled,
			monitoringUnit.Active,
		)
	}

	wantMonitoringFile := filepath.Join(install.SystemdUnitDir, "mwan-monitoring.service")
	if !slices.Equal(monitoringUnit.Files, []string{wantMonitoringFile}) {
		t.Fatalf(
			"mwan-monitoring.service Files = %v, want [%q]",
			monitoringUnit.Files,
			wantMonitoringFile,
		)
	}

	timerUnit, found := byName["mwan-monitoring-summary.timer"]
	if !found {
		t.Fatal("Units() missing mwan-monitoring-summary.timer")
	}

	if !timerUnit.Enabled || !timerUnit.Active {
		t.Fatalf(
			"unit %q has Enabled=%v Active=%v, want Enabled=true Active=true",
			"mwan-monitoring-summary.timer",
			timerUnit.Enabled,
			timerUnit.Active,
		)
	}

	wantTimerFiles := []string{
		filepath.Join(install.SystemdUnitDir, "mwan-monitoring-summary.service"),
		filepath.Join(install.SystemdUnitDir, "mwan-monitoring-summary.timer"),
	}
	if !slices.Equal(timerUnit.Files, wantTimerFiles) {
		t.Fatalf(
			"mwan-monitoring-summary.timer Files = %v, want %v",
			timerUnit.Files,
			wantTimerFiles,
		)
	}

	sysctlUnit, found := byName["systemd-sysctl.service"]
	if !found {
		t.Fatal("Units() missing systemd-sysctl.service")
	}

	wantSysctlFile := filepath.Join(install.SysctlDir, "99-quiet-console.conf")
	if !slices.Equal(sysctlUnit.Files, []string{wantSysctlFile}) {
		t.Fatalf("systemd-sysctl.service Files = %v, want [%q]", sysctlUnit.Files, wantSysctlFile)
	}

	if _, nmFound := byName["NetworkManager.service"]; nmFound {
		t.Fatal("Units() unexpectedly included NetworkManager.service")
	}
}

func TestMonitoringServiceUnit(t *testing.T) {
	t.Parallel()

	content, err := install.Read("mwan-monitoring.service")
	if err != nil {
		t.Fatalf("Read(%q) returned unexpected error: %v", "mwan-monitoring.service", err)
	}

	text := string(content)
	wantExecStart := "ExecStart=" + install.MonitoringBinaryPath + " watch"
	if got := findExecStart(text); got != wantExecStart {
		t.Fatalf("mwan-monitoring.service ExecStart = %q, want %q", got, wantExecStart)
	}

	for _, directive := range []string{
		"After=mwan-daemon.service",
		"Delegate=yes",
		"OOMScoreAdjust=1000",
		"StateDirectory=mwan-monitoring",
		"RuntimeDirectory=mwan-monitoring",
	} {
		if !hasUnitLine(text, directive) {
			t.Fatalf("mwan-monitoring.service missing directive %q", directive)
		}
	}
}

func TestMonitoringSummaryTimerUnits(t *testing.T) {
	t.Parallel()

	serviceBytes, err := install.Read("mwan-monitoring-summary.service")
	if err != nil {
		t.Fatalf("Read(mwan-monitoring-summary.service) failed: %v", err)
	}

	serviceText := string(serviceBytes)
	wantExec := "ExecStart=" + install.MonitoringBinaryPath + " summary-email --align-hour --queue-on-failure"
	if got := findExecStart(serviceText); got != wantExec {
		t.Fatalf("mwan-monitoring-summary.service ExecStart = %q, want %q", got, wantExec)
	}

	for _, directive := range []string{
		"Type=oneshot",
		"Nice=10",
		"MemoryMax=48M",
		"CPUQuota=10%",
	} {
		if !hasUnitLine(serviceText, directive) {
			t.Fatalf("mwan-monitoring-summary.service missing directive %q", directive)
		}
	}

	timerBytes, err := install.Read("mwan-monitoring-summary.timer")
	if err != nil {
		t.Fatalf("Read(mwan-monitoring-summary.timer) failed: %v", err)
	}

	timerText := string(timerBytes)

	for _, directive := range []string{
		"OnCalendar=*-*-* 20:00:00 America/Los_Angeles",
		"Persistent=true",
		"Unit=mwan-monitoring-summary.service",
		"WantedBy=timers.target",
	} {
		if !hasUnitLine(timerText, directive) {
			t.Fatalf("mwan-monitoring-summary.timer missing directive %q", directive)
		}
	}
}

func findExecStart(unitContent string) string {
	for line := range strings.SplitSeq(unitContent, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ExecStart=") {
			return trimmed
		}
	}

	return ""
}

func hasUnitLine(unitContent, want string) bool {
	for line := range strings.SplitSeq(unitContent, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}

	return false
}
