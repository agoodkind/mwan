# Engineering standards for mwan

This repository contains six Go modules:

- `proto/` (`goodkind.io/mwan/proto`): Protobuf schema and generated gRPC bindings for the `MwanDaemon` service.
- `install/` (`goodkind.io/mwan/install`): Embedded static systemd units, sysctl settings, and sysrepo access control policy.
- `cli/` (`goodkind.io/mwan/cli`): The pure-Go `mwan-cli` operator binary.
- `daemon/` (`goodkind.io/mwan/daemon`): The Linux `mwan-daemon` binary and gateway runtime packages.
- `provider/` (`goodkind.io/mwan/provider`): The OpenTofu provider for `mwan`.
- `hwtest/` (`goodkind.io/mwan/hwtest`): The standalone pure-Go `mwan-hwtest` hardware offload test harness (must not import `daemon/internal`).

Read [README.md](README.md) for binary usage, build commands, and test commands. Read [docs/architecture.md](docs/architecture.md) for the module layout and runtime architecture.

## Configure gateway and dataplane behavior

Compose shared packages inside [daemon/internal](daemon/internal) (`controller`, `api`, `forwarding`, `runtime`, `boot`, `checks`, `bgp`, `config`, `wanconfig`, `wanstate`, `notify`, and `tracing`) rather than reimplementing configuration loading, notifications, logging, BGP sessions, tracing, or WAN state. Keep `mwan-cli` in [cli/](cli) pure Go with zero cgo dependencies, communicating with `mwan-daemon` only through `proto/mwan/v1`.

Drive gateway behavior from a YANG-validated network document (`/etc/mwan/network.json`), which validates against [goodkind-mwan-steering.yang](daemon/yangpub/schema/goodkind-mwan-steering.yang). Do not hardcode routing rules, interface roles, or single-router topology assumptions in Go code. Use plain `internal` peers and `external` providers in code, comments, and documentation. Support runtime reload of that network document, and keep both OVS and non-OVS Linux kernel dataplane gateways working.

Load application settings through [daemon/internal/config](daemon/internal/config), which reads one TOML file (including the `[daemon]`, `[api]`, `[bgp]`, `[notify]`, and `[wanconfig]` tables) and overlays only `SMTP2GO_API_KEY` from environment variables (with `MWAN_CONFIG` selecting its file path). That environment overlay may change if email notifications move to an external subsystem. Do not read configuration environment variables directly inside individual commands or subsystems. Reject missing required fields at load time rather than substituting default values that fail on real hosts. Read addresses, paths, timeouts, mail addresses, and hostnames from configuration instead of hardcoding them.

## Write clean, current Go code

Read existing source files before modifying them, and do not assume existing code is correct simply because it is already in this repository.

Confirm with an operator whether `mwan` runs in any live deployment before preserving backward compatibility. As of 2026-12-13, `mwan` does not run anywhere in production, so delete obsolete fields, compatibility shims, and removed configuration formats instead. Prefer one source of truth over a compatibility layer, wire each feature into real runtime paths rather than fallback or test-only code, and reconcile related state as soon as a contract requires two values to stay in sync.

Share one Go type whenever two callers need identical data instead of defining bridge or adapter structs that copy fields one by one. Keep configuration loading, business logic, input and output, and flag parsing in separate files so one function does not parse flags and execute business logic together.

Declare environment variable names, prefixes, URLs, and other static strings as named constants at the top of each Go file. Preserve exact user-visible values unless an external boundary requires escaping or translation.

Write comments only when they explain intent, invariants, or constraints. Do not write comments that restate code or repeat a function name such as `// Foo does X` above `Foo`.

For cross-package call-path comments, keep every line under 55 visual columns so comments fit cleanly in split-diff views. Write in simple everyday English with separate `Callstack:` and `Called by:` sections. List major outgoing calls under `Calls:`, followed by numbered steps under `What it does:`. Add a plain-English `Example:` block when required.

Good example:

```go
// Init sets up OVS when the daemon starts.
//
// Callstack: start > controller > [OVS setup] > OVS
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - LiveState.SetFailedProbeListener (in wanstate)
//   - LiveState.SetObservationListener (in wanstate)
//   - startWorker (worker.go)
//
// What it does:
//  1. Watches WAN health so OVS can react
//     right away (when LiveState is set).
//  2. Starts the background OVS worker.
//
// Example:
//
//	When wan-a goes down, OVS updates routes
//	right away.
```

Bad example:

```go
// Init registers live-state reconciliation listeners and starts the background
// OVS worker goroutine.
//
// Call path:
//
//   Controller.Run -> Controller.initModules
//     (daemon/internal/controller/loop.go) -> module.Init
//       ├── env.LiveState != nil -> register probe and observation hooks
//       -> module.startWorker
//         (daemon/internal/controller/modules/ovs/worker.go)
//           -> goroutine -> module.runWorker
```

## Enforce generic boundaries

Keep orchestration, runtime, and shared state layers independent of concrete implementations. Define a small interface for the contract that every implementation shares. Place capabilities supported by only some implementations on optional extension interfaces.

- Depend on an interface at the orchestration layer instead of switching on string modes, booleans, or concrete types.
- Expose optional capabilities through extension interfaces checked with a type assertion at the boundary.
- Let each implementation register its own modules, hooks, and dependencies rather than listing them in a shared registry or struct. Select the concrete implementations in one startup location, such as `daemon/daemon.go`.
- Use generic event types and callback hooks on shared state instead of adding fields for one protocol or one subsystem.
- Place a package that one implementation owns inside the directory of that implementation. Keep a package that several implementations use outside all of their directories.
- Treat packet behavior that operators rely on as part of the shared contract. Run the same behavior tests against every implementation. Use an optional interface only for a capability that an implementation can lack without forwarding packets incorrectly.
- Pass an explicit dependency struct to constructors instead of passing a concrete orchestrator or querying another subsystem for state.

### Minimal interface and optional extension

Bad example:

```go
// Shared API handler branches on a concrete dataplane mode.
func (s *Server) ReadRules() ([]Rule, error) {
	if s.dataplaneMode == "ovs" {
		return s.ovsReader.DumpRules()
	}
	return nil, ErrUnsupported
}
```

Good example:

```go
// Dataplane defines the contract that every dataplane implements.
type Dataplane interface {
	Name() string
	ModuleList() []string
}

// RuleInspector is an optional capability for dataplanes that expose live rules.
type RuleInspector interface {
	ReadRules() ([]Rule, error)
}

func (s *Server) ReadRules() ([]Rule, error) {
	inspector, ok := s.dataplane.(RuleInspector)
	if !ok {
		return nil, ErrUnsupported
	}
	return inspector.ReadRules()
}
```

### Uniform runtime lifecycle

Bad example:

```go
// Runtime tracks every background service as a concrete field.
type App struct {
	controller *controller.Controller
	health     *health.Service
	api        *api.Server
}
```

Good example:

```go
// Service defines the lifecycle that every runtime loop shares.
type Service interface {
	Name() string
	Start(ctx context.Context) error
	Reload(ctx context.Context) error
	Stop(ctx context.Context) error
}

// App manages a uniform list of services.
type App struct {
	services []Service
}
```

### Generic hooks instead of protocol fields

Bad example:

```go
// Shared environment adds one field per protocol check.
type Env struct {
	OwnedLinkUp  *OwnedLinkUpHandler
	VerifyDHCPv4 *OwnedLinkUpHandler
}
```

Good example:

```go
// Shared environment exposes one generic link-readiness hook.
// One module owns the callback and handles every protocol.
type Env struct {
	OnLinkReady *LinkReadyHandler
}
```

### Directory layout by boundary owner

Bad example:

```text
daemon/internal/
  api/
  controller/
    modules/
      health/      # Separate runtime loop nested under controller.
  ovsconfig/       # OVS dataplane package at top level.
  ovsreport/       # OVS dataplane package at top level.
  ovstest/         # OVS test helper at top level.
```

Good example:

```text
daemon/internal/
  api/
  controller/
  dataplane/
    kernel/
    ovs/
      ovsconfig/   # Grouped under the OVS dataplane.
      ovsreport/   # Grouped under the OVS dataplane.
      ovstest/     # Grouped under the OVS dataplane.
  health/          # Top-level runtime loop beside controller and api.
  nptpolicy/       # Shared RFC 6296 math used by both dataplanes and wanstate.
```

## Keep builds, Docker, CI, and Make simple

Invoke module builds, quality checks, and tests through per-module Make targets (`make -C proto ...`, `make -C install ...`, `make -C cli ...`, `make -C daemon ...`, and `make -C provider ...`) instead of running `docker compose` commands directly. On macOS (Darwin), `make -C daemon <target>` starts a Linux builder container so Darwin hosts can compile and test Linux-only `libyang` and `libsysrepo` bindings.

Keep Dockerfiles, Compose files, and CI workflows declarative rather than scripting build or test logic inside them. Keep Makefiles clean and limited to short entry points, and avoid shell-script wrappers or long inline `sh -c` commands.

## Test, lint, and verify changes

Lints and quality checks always supersede any implementation plan. Fix every lint finding directly in code. Do not edit lint baseline files to hide findings, do not add `//nolint` directives without explicit operator authorization, do not add synthetic references or marker-method calls to satisfy a reachability tool, and do not write no-op `Close` methods. When fixing preexisting lint findings in a pull request stack, place lint fixes in a separate pull request below any behavioral pull request so reviewers can inspect behavioral changes cleanly.

Put all test assertions inside Go tests rather than in GitHub Actions workflow files. Write tests that verify real contracts and failure modes that motivated each change. Do not add compile-only tests, log-only tests, tests that assert implementation trivia, or tests that encode the history of a removed legacy format.

Keep unit tests fast by using mocks, fake time, and short test-specific timeouts. Give every subprocess and blocking wait an explicit deadline and cleanup routine. Keep real integration suites (`make -C daemon test-netns`, `make -C daemon test-firewall`, `make -C daemon test-protocol-namespace`, and `make -C daemon test-systemd`) for kernel and packet behavior that mocks cannot verify, and run tests fresh on every explicit test invocation.

Run the relevant build, lint, and test gates and verify every referenced file, symbol, commit, and behavior directly before reporting work complete. In the final report, state what changed, which verification gates ran, why any gate could not run, and what residual risk remains.
