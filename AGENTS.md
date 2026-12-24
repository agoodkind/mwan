# Engineering standards for mwan

This repository contains six Go modules:

- `proto/` (`goodkind.io/mwan/proto`): Protobuf schema and generated gRPC bindings for the `MwanDaemon` service.
- `install/` (`goodkind.io/mwan/install`): Embedded static systemd units, sysctl settings, and sysrepo access control policy.
- `cli/` (`goodkind.io/mwan/cli`): The pure-Go `mwan-cli` operator binary.
- `daemon/` (`goodkind.io/mwan/daemon`): The Linux `mwan-daemon` binary and gateway runtime packages.
- `provider/` (`goodkind.io/mwan/provider`): The OpenTofu provider for `mwan`.
- `fieldtest/` (`goodkind.io/mwan/fieldtest`): The `mwan-fieldtest` real-world gateway load test harness.

Read [README.md](README.md) for binary usage, build commands, and test commands. Read [docs/architecture.md](docs/architecture.md) for the module layout and runtime architecture.

All examples in this document are fictional guiding examples. Use them to guide structure and behavior rather than copying their names or code literally.

## Configure gateway and dataplane behavior

Compose existing shared packages inside [daemon/internal](daemon/internal) instead of reimplementing configuration loading, notifications, logging, BGP sessions, tracing, or WAN state. Keep `mwan-cli` in [cli/](cli) pure Go without cgo dependencies, communicating with `mwan-daemon` only through generated gRPC bindings in [proto/](proto).

Drive gateway behavior from a YANG-validated network document rather than hardcoding routing rules, interface roles, or single-router topology assumptions in Go code. Use plain `internal` peers and `external` providers in code, comments, and documentation. Support runtime reload of that network document, and keep every supported dataplane working.

Load application settings through one central configuration loader instead of reading files or environment variables inside individual commands or subsystems. Keep environment overrides explicit and minimal at that loader boundary. Reject missing required fields at load time rather than substituting default values that fail on real hosts. Read addresses, paths, timeouts, mail addresses, and hostnames from configuration instead of hardcoding them.

## Write clean, current Go code

Read existing source files before modifying them, and do not assume existing code is correct simply because it is already in this repository.

Confirm with an operator whether `mwan` runs in any live deployment before preserving backward compatibility. As of 2026-12-13, `mwan` does not run anywhere in production, so delete obsolete fields, compatibility shims, and removed configuration formats instead. Prefer one source of truth over a compatibility layer, wire each feature into real runtime paths rather than fallback or test-only code, and reconcile related state as soon as a contract requires two values to stay in sync.

Share one Go type whenever two callers need identical data instead of defining bridge or adapter structs that copy fields one by one. Keep configuration loading, business logic, input and output, and flag parsing in separate files so one function does not parse flags and execute business logic together.

Declare environment variable names, prefixes, URLs, and other static strings as named constants at the top of each Go file. Preserve exact user-visible values unless an external boundary requires escaping or translation.

## Enforce generic boundaries

Keep orchestration, runtime, and shared state layers independent of concrete implementations. Define a small interface for the contract that every implementation shares. Place capabilities supported by only some implementations on optional extension interfaces.

- Depend on an interface at the orchestration layer instead of switching on string modes, booleans, or concrete types.
- Expose optional capabilities through extension interfaces checked with a type assertion at the boundary.
- Let each implementation register its own modules, hooks, and dependencies rather than listing them in a shared registry or struct. Pick the concrete implementations in one startup location, such as `daemon/daemon.go`.
- Use generic event types and callback hooks on shared state instead of adding fields for one protocol or one subsystem.
- Place a package that one implementation owns inside the directory of that implementation. Keep a package that several implementations use outside all of their directories.
- Treat packet behavior that operators rely on as part of the shared contract. Run the same behavior tests against every implementation. Use an optional interface only for a capability that an implementation can lack without forwarding packets incorrectly.
- Pass an explicit dependency struct to constructors instead of passing a concrete orchestrator or querying another subsystem for state.

### Examples

These selected non-exhaustive examples are fictional guides for generic boundaries. Do not copy or implement them literally.

Bad example (handler branching on concrete backend modes):

```go
// Shared API handler branches on a concrete storage mode.
func (s *Server) ListSnapshots() ([]Snapshot, error) {
	if s.storageMode == "s3" {
		return s.s3Client.FetchSnapshots()
	}
	return nil, ErrUnsupported
}
```

Good example (minimal interface with optional extension):

```go
// Storage defines a contract that every storage backend implements.
type Storage interface {
	Name() string
	TaskList() []string
}

// SnapshotLister is an optional capability for backends that expose snapshots.
type SnapshotLister interface {
	ListSnapshots() ([]Snapshot, error)
}

func (s *Server) ListSnapshots() ([]Snapshot, error) {
	lister, ok := s.storage.(SnapshotLister)
	if !ok {
		return nil, ErrUnsupported
	}
	return lister.ListSnapshots()
}
```

Bad example (runtime storing concrete worker fields):

```go
// Runtime tracks every background loop as a concrete field.
type App struct {
	scheduler *scheduler.Runner
	metrics   *metrics.Collector
	web       *web.Server
}
```

Good example (uniform runtime lifecycle slice):

```go
// Worker defines a lifecycle that every runtime loop shares.
// ValidateReload runs across every worker before any ApplyReload
// call modifies active state.
type Worker interface {
	Name() string
	Start(ctx context.Context) error
	ValidateReload(ctx context.Context, next ReloadPlan) error
	ApplyReload(ctx context.Context, next ReloadPlan)
	Stop(ctx context.Context) error
}

// App manages a uniform list of workers.
type App struct {
	workers []Worker
}
```

Bad example (environment adding one field per protocol):

```go
// Shared environment adds one field per protocol check.
type Env struct {
	OnHTTPReady *ReadyHandler
	OnGRPCReady *ReadyHandler
}
```

Good example (generic readiness hook owned by one module):

```go
// Shared environment exposes one generic readiness hook.
// One module owns the callback and handles every protocol.
type Env struct {
	OnEndpointReady *ReadyHandler
}
```

Bad example (directory scattering backend helpers and nesting runtime loops):

```text
service/internal/
  api/
  scheduler/
    tasks/
      metrics/      # Separate runtime loop nested under scheduler.
  s3auth/           # S3-only helper at top level.
  s3retry/          # S3-only helper at top level.
  s3test/           # S3 test helper at top level.
```

Good example (directory grouping backend helpers under their owner and keeping shared packages at top level):

```text
service/internal/
  api/
  checksum/         # Shared checksum math used by both storage backends and audit.
  metrics/          # Top-level runtime loop beside scheduler and api.
  scheduler/
  storage/
    local/
    s3/
      s3auth/       # Grouped under S3 storage backend.
      s3retry/      # Grouped under S3 storage backend.
      s3test/       # Grouped under S3 storage backend.
```

## Prefer existing standards over custom mechanisms

Before building custom state, timers, retries, or coordination, check whether a protocol, Linux, systemd, Open vSwitch, or a library that `mwan` already imports provides that behavior. Apply this check during planning and review as well as during implementation.

- Read the actual specification, manual, or library source code before rejecting an existing mechanism. Do not rely on memory.
- Write custom code only for a concrete reason, such as a measured hardware limit, a missing feature, or a project requirement. Record the specification or library you checked and why it did not meet the requirement in a comment beside the code.
- Do not justify custom code with vague preferences such as "we need more control" or "it was easier."
- When an existing standard covers most of the requirement, adopt the standard and write code only for the missing part.
- Delete custom code once the reason for maintaining it no longer applies.

### Examples

These selected non-exhaustive examples are fictional guides for preferring standards. Do not copy or implement them literally.

Bad example (second daemon maintaining sessions across a restart):

Run a second proxy daemon solely to stay alive and keep peer sessions open during an application restart. Both daemons then require separate units, configuration, IPC, failure handling, and tests even though a protocol graceful-restart mechanism already covers clean restarts.

Good example (single daemon using protocol graceful restart):

Run control logic and the protocol speaker in one server process and use protocol graceful restart for clean restarts. After a clean restart, send restart and state-preserved flags only when active forwarding continued uninterrupted. Peers then retain state during a brief reconnect without a second daemon or custom retention code.

Good example (justified custom code for a missing engine feature):

When a packet engine does not provide a native checksum-neutral header rewrite action, compute the adjustment in a small shared helper package and compile standard rewrite rules. Document the checked engine specification beside the helper, and delete that custom compiler once native support meets hardware requirements.

## Write comments for a reader dropped into any file

Write comments only when they explain intent, invariants, or constraints. Do not write comments that restate code or repeat a function name such as `// Foo does X` above `Foo`.

A reader opening any file without prior context must immediately see where a function sits in `mwan`, what calls it, what it calls, why its order or constraints matter, and a real scenario.

- Keep structured sections (`Callstack:`, `Called by:`, `Calls:`, `What it does:`, `Example:`) so every entry point and helper shows its place in `mwan`.
- Write `What it does:` in plain English that explains intent, ordering, and constraints instead of restating Go loops or return statements.
- Define domain terms in plain words instead of writing bare phrases such as "the reconciliation sequence" or "the module list" without explaining how a controller sync pass works.
- Write `Example:` with a real gateway scenario and concrete outcome instead of repeating a function signature or constant string.
- Omit `Calls:` when a function does not call other helpers, rather than writing `Calls: - none`.
- Keep every line under 55 visual columns for clean split-diff views.

### Examples

These selected non-exhaustive examples are fictional guides for reader-ready comments. Do not copy or implement them literally.

Bad example (dense call tree restating implementation):

```go
// Init registers eviction listeners and starts a background sync goroutine.
//
// Call path:
//
//   Scheduler.Run -> Scheduler.initTasks
//     (service/internal/scheduler/loop.go) -> cache.Init
//       ├── env.Store != nil -> register eviction hooks
//       -> cache.startSync
//         (service/internal/cache/sync.go)
//           -> goroutine -> cache.runSync
```

Good example (plain-English callstack and scenario):

```go
// Init prepares local caching when server starts.
//
// Callstack: start > scheduler > [cache setup] > cache
//
// Called by:
//
//	Scheduler.Run -> initTasks (loop.go)
//
// Calls:
//   - Store.OnEvict (in store)
//   - startSync (sync.go)
//
// What it does:
//  1. Watches item evictions so cache refreshes
//     prices right away (when Store is set).
//  2. Starts a background cache sync worker.
//
// Example:
//
//	When item-42 expires, cache refreshes price
//	right away.
```

Bad example (constructor comment restating a return statement):

```go
// NewLocal returns a local disk store.
//
// Callstack: start > server > [local] > loop
//
// Called by:
//
//	loadStartup -> pickStorage (manifest.go)
//
// Calls:
//   - none (returns Store value)
//
// What it does:
//  1. Returns a local Store value.
//
// Example:
//
//	Calling NewLocal returns a Store struct.
func NewLocal() Store {
	return Store{}
}
```

Good example (constructor comment stating intent and startup scenario):

```go
// NewLocal creates a local disk storage backend.
//
// Callstack: start > server > [local] > loop
//
// Called by:
//
//	loadStartup -> pickStorage (manifest.go)
//	newReloader -> pickStorage (manifest.go)
//
// What it does:
//  1. Configures server to store records on
//     local disk instead of cloud object storage.
//
// Example:
//
//	When config.json omits a cloud block,
//	startup builds this backend and reports
//	mode "local".
func NewLocal() Store {
	return Store{}
}
```

Bad example (loop narration with Calls: - none):

```go
// TaskOrder extends base with local store tasks.
//
// Callstack: start > scheduler > [local] > loop
//
// Called by:
//
//	scheduler.New -> Config.taskOrder (roles.go)
//
// Calls:
//   - none (builds ordered slice)
//
// What it does:
//  1. Loops over base and appends migrate and
//     index after schema.
//  2. Appends cleanup at the end.
//
// Example:
//
//	TaskOrder returns a slice of strings.
func (Store) TaskOrder(base []string) []string
```

Good example (comment explaining sync passes and why task order matters):

```go
// TaskOrder returns an ordered list of tasks
// that apply config.json on startup, reload,
// and periodic sync.
//
// Callstack: start > scheduler > [local] > loop
//
// Called by:
//
//	scheduler.New -> Config.taskOrder (roles.go)
//	taskconfig.Build (roles.go)
//
// What it does:
//  1. Starts from base, shared tasks that open
//     sockets, load credentials, and verify
//     schemas.
//  2. Places migrate and index right after
//     schema so disk tables exist before API
//     handlers serve reads.
//  3. Places cleanup last so old files delete
//     only after active indexes succeed.
//
// Example:
//
//	On a local-disk node, each sync pass runs
//	sockets, auth, schema, migrate, index, api,
//	and cleanup in that order.
func (Store) TaskOrder(base []string) []string
```

## Keep builds, Docker, CI, and Make simple

Invoke module builds, quality checks, and tests through per-module Make targets (`make -C proto ...`, `make -C install ...`, `make -C cli ...`, `make -C daemon ...`, `make -C provider ...`, and `make -C fieldtest ...`) instead of running `docker compose` commands directly. On macOS (Darwin), `make -C daemon <target>` starts a Linux builder container so Darwin hosts can compile and test Linux-only `libyang` and `libsysrepo` bindings.

Keep Dockerfiles, Compose files, and CI workflows declarative rather than scripting build or test logic inside them. Keep Makefiles clean and limited to short entry points, and avoid shell-script wrappers or long inline `sh -c` commands.

## Separate fast daemon tests from real-world load tests

Keep `daemon/` tests fast and isolated, and treat `fieldtest/` as a real-world gateway load harness rather than a unit test suite. A namespace run on one Linux host proves that `fieldtest` works. Only a run across physical ports and a real gateway produces a load result.

- In `daemon/`, use narrow fakes, event channels, and targeted integration suites without spinning up heavy external services or sleeping.
- In `fieldtest/`, test real packet paths and real forwarding processes rather than loopback sockets, hardcoded packet counts, or skipped reads.
- Separate `measured`, `not_measured`, and `not_applicable` states. Never turn missing data, empty files, sample gaps, or failed commands into zero.
- Declare needed capabilities on each test, fail preflight when an expected capability is missing, and report an unsupported test as `not_applicable` rather than `pass`.
- Attribute packet loss only when hop-by-hop counts balance against recorded drop counters. Report unexplained loss as unknown rather than guessing a limiter.
- Prove that the load host is not the bottleneck before blaming a gateway, including separating sender and receiver CPU cores and checking host ceilings first.
- Compare every speed result against the best stored baseline for matching gateway hardware and link speed, and fail on an unexplained drop.
- Send traffic that matches the tested change in address family and destination.
- Record state changes as continuous events rather than periodic polling, and validate preconditions such as link speed, peer sessions, and absent backup routes before starting.
- Prove every `fieldtest/` check with a real injected failure before marking it enforced, and bind cached results to binary, config, lab, and harness hashes.
- Show the exact command and output of a real run as proof. Pull request counts, signatures, and passing unit tests do not prove that a harness works.

| Scope | What runs | Timing | Proof boundary |
| --- | --- | --- | --- |
| `daemon/` unit test | Package under test with narrow fakes | Fake clock or event channels | Contract logic only |
| `daemon/` integration suite | Real daemon in isolated `netns`, firewall, protocol, or systemd suite | Event waits with context deadlines | Host control plane and kernel behavior |
| `fieldtest/` namespace run | Harness against real daemon across local Linux namespaces | Event waits and real packets | Proves harness catches injected drops |
| `fieldtest/` hardware run | Harness across physical ports and real gateway | Real load windows and continuous event streams | Valid load and offload measurement |

### Examples

These selected non-exhaustive examples are fictional guides for daemon tests versus real-world load tests. Do not copy or implement them literally.

Bad example (daemon test sleeping on external services):

```go
func TestConfigReloadRejectsPortChange(t *testing.T) {
	startDatabaseAndBroker(t)
	sendReloadSignal(t)
	time.Sleep(5 * time.Second)
}
```

Good example (daemon test using narrow fakes and event channels):

```go
func TestConfigReloadRejectsPortChange(t *testing.T) {
	svc := NewWidgetService(fakeStore)
	err := svc.ValidateReload(ctx, changedListenPort)
	if !errors.Is(err, ErrRestartRequired) {
		t.Fatalf("got %v, want %v", err, ErrRestartRequired)
	}

	signals <- reloadSignal
	alert := <-fakeAlerts.sent
	if alert.Kind != "config_reload" {
		t.Fatalf("got alert %q, want config_reload", alert.Kind)
	}
}
```

Bad example (load harness faking a packet path and turning missing data into zero):

```mermaid
flowchart LR
    S["Sender (127.0.0.1)"] -->|"skip reading last 5"| R["Receiver (127.0.0.1)"]
    E["Empty port_stats.json"] -->|"treated as 0"| P["PASS (false green)"]
```

Good example (load harness measuring a real packet path with explicit states and real failure injection):

```mermaid
flowchart LR
    C["Client namespace or port"] -->|"matching family traffic"| G["Gateway under test"]
    G -->|"firewall drops 5 packets"| S["Server namespace or port"]
    S --> L["Balanced hop-by-hop ledger"]
    E["Empty port_stats.json"] -->|"state: not_measured"| F["FAIL (not_measured)"]
    L -->|"5 drops explained"| V["FAIL (5 lost packets)"]
```

## Test, lint, and verify changes

Lints and quality checks always supersede any implementation plan. Fix every lint finding directly in code. Do not edit lint baseline files to hide findings, do not add `//nolint` directives without explicit operator authorization, do not add synthetic references or marker-method calls to satisfy a reachability tool, and do not write no-op `Close` methods. When fixing preexisting lint findings in a pull request stack, place lint fixes in a separate pull request below any behavioral pull request so reviewers can inspect behavioral changes cleanly.

Put all test assertions inside Go tests rather than in GitHub Actions workflow files. Write tests that verify real contracts and failure modes that motivated each change. Do not add compile-only tests, log-only tests, tests that assert implementation trivia, or tests that encode the history of a removed legacy format.

Keep unit tests fast by using mocks, fake time, and short test-specific timeouts. Give every subprocess and blocking wait an explicit deadline and cleanup routine. Keep real integration suites (`make -C daemon test-netns`, `make -C daemon test-firewall`, `make -C daemon test-protocol-namespace`, and `make -C daemon test-systemd`) for kernel and packet behavior that mocks cannot verify, and run tests fresh on every explicit test invocation.

Run the relevant build, lint, and test gates and verify every referenced file, symbol, commit, and behavior directly before reporting work complete. In the final report, state what changed, which verification gates ran, why any gate could not run, and what residual risk remains.
