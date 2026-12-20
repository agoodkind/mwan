# Execution Ledger: Separate `proto/`, `cli/`, `install/`, and unified `daemon/`

**Epic:** `MWAN-698` (In Progress)
**Worktree:** `/Volumes/Scratch/tmp/mwan-daemon-cli-proto.m4iEW1dg/wt`
**Branch:** `refactor/daemon-cli-proto-split`
**Base commit:** `35aa60ec54dd1e0c4de5850b9b08912ba9411b7d` (`origin/main`)
**PR plan:** Single ready-for-review pull request on `agoodkind/mwan` opened with `/Users/agoodkind/.agents/skills/pr/SKILL.md` once all gates pass.

## Issue Status

| Tack ID | Scope | Status | Verification | Commit |
|---|---|---|---|---|
| `MWAN-699` | Standalone `proto/` module (`goodkind.io/mwan/proto`) | Done | `make -C proto generate`, `make -C proto build-check`, `make -C proto build` passed | `30485f33`, `250b4755` |
| `MWAN-700` | Rename `gateway/` to `daemon/`, plain terms, delete self-installer, merge `mwan-daemon` | Done | `make -C daemon compose-check`, `go build ./cmd/mwan-daemon`, `make -C daemon test` passed | `9b025b43` |
| `MWAN-701` | In-process `forwarding.FamilyStatus` and live gRPC `api` | Done | Included in `make -C daemon test` and `go build ./cmd/mwan-daemon` | `9b025b43` |
| `MWAN-702` | Standalone pure-Go `cli/` module (`mwan-cli`) | Done | `make -C cli build`, `make -C cli build-check`, `make -C cli test` passed natively on macOS | `4a9f02de`, `72c6850f` |
| `MWAN-703` | Delete lint baselines, fix surfaced findings, upgrade Go comments | In Progress | `check-yang` passed; `build-check` reported 1,750 `golangci-lint`, 350 `staticcheck-extra`, 49 advisory `deadcode`, `lint-format`; Slices 1 and 2 running | Pending |
| `MWAN-704` | Top-level `install/`, OpenTofu `provider/`, Makefiles, Docker, CI/Release | Done | `make -C install build`, `make -C install test`, `make -C provider build-check`, `make -C provider test` passed | `006feeae`, `e35689b1`, `0781b6c5`, `e9223821` |
| `MWAN-705` | Update and pass unit, YANG, netns, firewall, protocol, and systemd suites | In Progress | Integration Tests Updater subagent running | Pending |
| `MWAN-706` | Remove OPNsense docs, write `install/README.md` and `docs/architecture.md`, audits | In Progress | Docs deleted/updated (`7f4a9cf7`), BFD/GR docs added (`d749dc64`), final audits pending | `7f4a9cf7`, `d749dc64` |

## Commits on `refactor/daemon-cli-proto-split`

- `e07efc9c` Add implementation plan and execution ledger for daemon, cli, proto, and install split
- `30485f33` Apply go-makefile notices (`proto/.go-mk-applied-notices`)
- `250b4755` Add standalone pure-Go proto module with MwanDaemon RPCs
- `006feeae` Apply go-makefile notices (`install/.go-mk-applied-notices`)
- `e35689b1` Add top-level install module with static host files and documentation
- `4a9f02de` Apply go-makefile notices (`cli/.go-mk-applied-notices`)
- `72c6850f` Add standalone pure-Go cli module for mwan-cli over gRPC
- `0781b6c5` Update provider, Makefiles, and GitHub workflows for five-module layout
- `7f4a9cf7` Remove OPNsense references and add architecture documentation
- `d749dc64` Document BFD and BGP Graceful Restart expectations for internal peers
- `9b025b43` Unify mwan-daemon runtime, in-process forwarding status, and live gRPC API
- `e9223821` Recommend make build instead of build-check in README and root Makefile

## Operator Decisions Captured During Execution

- Single pull request (not a stack) opened on `agoodkind/mwan` after all verification gates pass.
- Include the tables of changes from the plan and a before/after repository file tree in the pull request description.
- Document explicitly that operators must configure BFD and BGP Graceful Restart on internal BGP peers (`docs/architecture.md`, `install/README.md`, `docs/downstream.md`, `docs/mwan.md`, `daemon/internal/config/config.go`, `daemon/internal/bgp/forwarding.go`).
- Recommend `make build` instead of `make build-check` in docs and root `Makefile` (`README.md`, `Makefile` updated in `e9223821`).
- Keep the three currently running subagents active to completion; use `Gemini Helium (Medium)` for all subsequent bounded subagents (starting with Lint Slice 3).
- Zero lint baseline files across all 5 modules, zero `//nolint` directives, zero synthetic reachability calls, zero no-op `Close` methods.
- Hard Go doc comment rule on every new or edited Go comment across all 5 modules (context + role, inputs/returns/side effects, invariants/failure behavior, never restate signature, never gesture vaguely, avoid Go code snippets in comments and show concrete real-life operational examples instead).

## Active Subagents (in flight at compaction checkpoint)

- `f79c3885-d453-4356-ab57-3f5e58ad3cbe` — Integration Tests Updater (`daemon/integration/`)
- `194d1965-2ed0-4516-82e2-31f4b67cc278` — Lint Cleaner Controller (`daemon/internal/controller/`)
- `dcbdc2c5-1019-483e-9c3b-0c87bdf495e2` — Lint Cleaner Netif BGP API (`daemon/internal/{netif,bgp,bgpsession,api,config,forwarding,clock,email,logging,notify,tracing,atomicfile,configstate,testsmtp}/`)

## Saved Lint Artifacts

- Full scan log: `/Volumes/Scratch/tmp/mwan-daemon-build-check.log`
- Slice 1 (controller, 490 findings): `/Volumes/Scratch/tmp/lint-slice1-controller.txt`
- Slice 2 (netif/bgp/api/config/etc., 1044+ findings): `/Volumes/Scratch/tmp/lint-slice2-netif-bgp-api.txt`
- Slice 3 (remaining packages: `networkjson`, `internal/observation`, `firewall`, `internal/networkd`, `internal/wanstate`, `internal/pd`, `internal/yangpub`, `internal/runtime`, `interfaceintent`, `internal/nptpolicy`, `internal/resolved`, `yangschema`, `internal/linkboot`, `internal/checks`, `internal/wanconfig`, `tools`, `networkload`, `internal/boot`, `version`, `yangpub`, `stackspec`, `cmd`, `connectionid`): `/Volumes/Scratch/tmp/lint-slice3-rest.txt`
- Advisory deadcode list (49 items): `/Volumes/Scratch/tmp/lint-deadcode.txt`

## Pre-Compaction Conversation Export

- Clyde export: `/Users/agoodkind/.gemini/antigravity-cli/brain/bf5c54a1-87c7-4267-ba1a-46d1bb97b8a9/scratch/clyde-pre-compact.md`
- Conversation ID: `gemini:bf5c54a1-87c7-4267-ba1a-46d1bb97b8a9`
- Prior planning conversation ID: `01a29559-7db6-7542-a74e-5a5a5f8df93d`

## Remaining Steps After Compaction

1. Check `manage_subagents(Action="list")` and collect completions from `f79c3885-d453-4356-ab57-3f5e58ad3cbe`, `194d1965-2ed0-4516-82e2-31f4b67cc278`, and `dcbdc2c5-1019-483e-9c3b-0c87bdf495e2`.
2. Launch Lint Slice 3 subagent (`Model: "Gemini Helium (Medium)"`) against `/Volumes/Scratch/tmp/lint-slice3-rest.txt` and relevant deadcode items (move any `provider/`-consumed projection helpers if `deadcode` requires it, or remove genuinely unreachable internal code).
3. Commit finished slices (`daemon/integration/`, lint slices 1/2/3).
4. Run `make -C daemon build`, `make -C daemon test`, `make -C daemon check-yang`, `make -C daemon test-netns`, `make -C daemon test-firewall`, `make -C daemon test-protocol-namespace`, and `make -C daemon test-systemd` until all pass; mark `MWAN-703` and `MWAN-705` Done.
5. Run final audits across `/Volumes/Scratch/tmp/mwan-daemon-cli-proto.m4iEW1dg/wt`:
   - `rg -i opnsense` (exclude `docs/plans/2026-12-20-*`) -> zero matches
   - `rg -n '\b(ifmgr|forwardingready|installspec|MWANAgent|installfile)\b' daemon/ cli/ proto/ install/ provider/ .github/ Makefile` -> zero matches
   - `find . -name '*-baseline.txt'` -> zero files
   - Audit added/edited Go comments against the hard comment rule.
   - Re-verify `make -C proto build`, `make -C install build`, `make -C cli build`, `make -C provider build` if any files changed.
6. Update this ledger with final hashes and test results, commit, and mark `MWAN-706` and Epic `MWAN-698` Done.
7. Push `refactor/daemon-cli-proto-split` and open the single ready-for-review PR on `agoodkind/mwan` following `/Users/agoodkind/.agents/skills/pr/SKILL.md`.
