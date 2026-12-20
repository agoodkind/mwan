# Execution Ledger: Separate `proto/`, `cli/`, `install/`, and unified `daemon/`

**Epic:** `MWAN-698`
**Branch:** `refactor/daemon-cli-proto-split`
**Base commit:** `35aa60ec54dd1e0c4de5850b9b08912ba9411b7d`

## Issue Status

| Tack ID | Scope | Status | Verification | Commit |
|---|---|---|---|---|
| `MWAN-699` | Standalone `proto/` module (`goodkind.io/mwan/proto`) | Todo | Pending | — |
| `MWAN-700` | Rename `gateway/` to `daemon/`, plain terms, delete self-installer, merge `mwan-daemon` | Todo | Pending | — |
| `MWAN-701` | In-process `forwarding.FamilyStatus` and live gRPC `api` | Todo | Pending | — |
| `MWAN-702` | Standalone pure-Go `cli/` module (`mwan-cli`) | Todo | Pending | — |
| `MWAN-703` | Delete lint baselines, fix surfaced findings, upgrade Go comments | Todo | Pending | — |
| `MWAN-704` | Top-level `install/`, OpenTofu `provider/`, Makefiles, Docker, CI/Release | Todo | Pending | — |
| `MWAN-705` | Update and pass unit, YANG, netns, firewall, protocol, and systemd suites | Todo | Pending | — |
| `MWAN-706` | Remove OPNsense docs, write `install/README.md` and `docs/architecture.md`, audits | Todo | Pending | — |

## Log

- **2026-12-20**: Created worktree `/Volumes/Scratch/tmp/mwan-daemon-cli-proto.m4iEW1dg/wt` on `refactor/daemon-cli-proto-split`, created Tack epic `MWAN-698` and issues `MWAN-699` through `MWAN-706`, and committed plan and ledger.
