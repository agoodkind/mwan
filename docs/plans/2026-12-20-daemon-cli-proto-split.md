# Separate `proto/`, `cli/`, `install/`, and unified `daemon/` (`mwan-daemon` and `mwan-cli`) Implementation Plan

**Goal:** Reorganize `mwan` into five top-level directories (`proto/`, `cli/`, `install/`, `daemon/`, and `provider/`), unify the interface controller and gRPC API into `mwan-daemon`, move live operator commands to pure-Go `mwan-cli` over gRPC, remove self-installation and OPNsense references, replace bespoke terms with plain unified terms, and eliminate all lint baselines with substantive Go doc comments.

**Worktree:** `/Volumes/Scratch/tmp/mwan-daemon-cli-proto.m4iEW1dg/wt` on branch `refactor/daemon-cli-proto-split` (branched from `origin/main` commit `35aa60ec54dd1e0c4de5850b9b08912ba9411b7d`).

## Tack Tracking

- Epic: `MWAN-698` — Separate proto, cli, install, and unified mwan-daemon with plain terminology and full lint cleanup
- `MWAN-699`: `[proto] Extract standalone pure-Go goodkind.io/mwan/proto module and define MwanDaemon RPCs`
- `MWAN-700`: `[daemon] Rename gateway/ to daemon/, replace bespoke terms, delete self-installer, and merge into mwan-daemon`
- `MWAN-701`: `[daemon] Replace forwardingready Unix JSON socket with in-process forwarding status and live gRPC API`
- `MWAN-702`: `[cli] Create standalone pure-Go mwan-cli module over gRPC`
- `MWAN-703`: `[lint] Delete legacy lint baselines, fix surfaced lint findings, and upgrade Go doc comments`
- `MWAN-704`: `[install+provider] Move static host files to top-level install/, update OpenTofu provider, Makefiles, Docker, and CI/Release`
- `MWAN-705`: `[tests] Update and pass unit, netns, firewall, protocol, and systemd suites`
- `MWAN-706`: `[docs] Remove all OPNsense references, write install/README.md and docs/architecture.md, and maintain execution ledger`

## Plain Terminology Map

| Legacy term | Plain replacement | Affected areas |
|---|---|---|
| `gateway/` module and directory | `daemon/` (`goodkind.io/mwan/daemon`) | Directory, `go.mod`, imports, Docker, CI, `provider/` |
| `mwan ifmgr` and `mwan agent` | `mwan-daemon` (`mwan-daemon.service`) | Binary, systemd unit, logs, `[daemon]` TOML section |
| `internal/ifmgr` and `ifmgr.Daemon` | `internal/controller` and `controller.Controller` | Go package, modules directory, types, logs |
| `internal/agent` and `MWANAgent` | `internal/api` and `MwanDaemon` service | Go package, `proto/mwan/v1/mwan.proto`, `[api]` TOML section |
| `internal/forwardingready` and `readiness` | `internal/forwarding` (`StatusUnknown`, `StatusUp`, `StatusDown`) and `GetForwardingStatus` | Go package, BGP route gating, gRPC API, tests |
| `internal/commandline` | `internal/runtime`, `internal/boot`, and `internal/checks` | Go packages |
| `installspec` and `mwan install` | Top-level `install/` (`goodkind.io/mwan/install`) with `install/README.md` | Systemd units, sysctl, NACM XML, `provider/` data source |
| `internal/installfile` | `internal/atomicfile` | Atomic file writer for state journals and `.link`/`.network` files |
| `mwan` operator binary | `mwan-cli` in `cli/` (`goodkind.io/mwan/cli`) | Binary, top-level module, Makefile |
| `opnsense`, `downstream`, `upstream` | `internal` peers and `external` providers | Documentation, README, AGENTS, comments |

## Global Constraints

- `wanconfig` remains the identifier for the YANG and RESTCONF stack (`build/wanconfig.env`, `rousette`, `nghttpx-wanconfig.service`, `/usr/local/share/wanconfig/yang`).
- Delete all legacy lint baseline files in `daemon/` and `provider/` and create zero new baseline files.
- Never add `//nolint` directives, synthetic reachability calls, or no-op `Close` methods.
- Every new or edited Go comment across all five modules states operational context and high-level role, material inputs, return values, and observable side effects, plus non-obvious invariants or failure behavior, without restating the signature or gesturing vaguely toward unnamed components.

## Execution Phases

1. **Step 1 (`MWAN-698`)**: Create worktree, Tack epic and 8 child issues, plan file, and execution ledger.
2. **Step 2 (`MWAN-699`, `MWAN-704` part 1)**: Create standalone pure-Go `proto/` (`goodkind.io/mwan/proto`) and top-level `install/` (`goodkind.io/mwan/install`) in parallel.
3. **Step 3 (`MWAN-700`, `MWAN-701`)**: Rename `gateway/` to `daemon/`, rename bespoke packages and config sections, delete self-installer and retired local CLI commands, replace Unix JSON forwarding socket with in-process `forwarding.FamilyStatus`, connect `internal/api` to live `wanstate.Store` / `ovsreport` / `bgp` / `forwarding`, split `internal/commandline` into `internal/runtime`, `internal/boot`, and `internal/checks`, and update Docker/Compose/Makefiles.
4. **Step 4 (`MWAN-702`)**: Create standalone pure-Go `cli/` (`goodkind.io/mwan/cli`, `mwan-cli`) over gRPC with bufconn tests.
5. **Step 5 (`MWAN-704` part 2)**: Update `provider/` (`mwan_role` reading `install/`, `mwan_release` matching `mwan-daemon`, remove drift test/stage/job, zero baselines), root `Makefile`, `.gitignore`, `.dockerignore`, and `.github/workflows/`.
6. **Step 6 (`MWAN-703`)**: Run full lint gates without baseline files, partition and fix all `golangci-lint`, `staticcheck-extra`, `deadcode`, and `gocyclo` findings across all five modules, and upgrade Go doc comments.
7. **Step 7 (`MWAN-705`)**: Update integration tests to `mwan-daemon`, gRPC `GetForwardingStatus`, `mwan-cli`, and `install/` units; pass `test`, `check-yang`, `test-netns`, `test-firewall`, `test-protocol-namespace`, and `test-systemd`.
8. **Step 8 (`MWAN-706`)**: Delete `docs/opnsense.md` and `docs/ops/opnsense/`, remove all OPNsense references, write `docs/architecture.md`, audit terminology and comments, finalize ledger, and close Tack tickets.
