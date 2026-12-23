# hwtest (`goodkind.io/mwan/hwtest`)

`hwtest` is the standalone pure-Go hardware offload test harness (`mwan-hwtest`) for validating `mwan` on a BlueField-2 card and an external test server from outside `mwan-daemon`. It does not import `daemon/internal`, does not use cgo, Python, or shell scripts, and does not include lab addresses or public release wiring.

## Package layout

| Package | Responsibility |
| --- | --- |
| `cmd/mwan-hwtest` | Process entry point delegating to `internal/cli` |
| `internal/cli` | Command execution and exit code mapping |
| `internal/version` | Link-time build metadata stamped by `go-build.mk` |
| `internal/spec` | Strict JSON loading, validation, and SHA-256 hashing for lab files and test plans |
| `internal/result` | Three-state measurements (`measured`, `not_measured`, `not_applicable`), run identity, cache reuse, and exit codes |
| `internal/checks` | Registry mapping all 24 rows of `mwan-bf2-poc/WORKLOG.md` ("Test harness checks") to their enforcement kind, package, and unit test |
| `internal/runner` | Allowlisted argument-list subprocess execution without a shell, duration-based timeouts, exit status, and stderr tail |
| `internal/transport` | Agent client and dialer interfaces plus `ConnectionError` preserving stderr tails |
| `internal/controller` | Preflight pings, fail-fast required steps, and guaranteed cleanup |
| `internal/journal` | Pre-run baseline capture (including logger process CPU), write-before-apply journal, LIFO restore, and baseline diffing |
| `internal/counters` | Empty-safe DPDK `xstats` parsing (`not_measured` instead of zero), sampler gap detection, counter reset rejection, chip-wide counter detection, and qdisc parsing |
| `internal/ledger` | Per-step packet ledger balancing wire offered load, control-frame subtraction, drop attribution, and `limiter unknown` reporting |
| `internal/traffic` | Pinned `iperf3` `3.21` (`--gsro`) check, sequenced probe verification for duplicates/wrong source/wrong payload/gaps, zero-rate second series, and RFC 2544 math |
| `internal/scenarios/lifecycle` | MTU matrix expansion, BFD `Up` precondition, matching address-family check, BIRD route withdrawal/backup checks, and transition delivery checks |
| `internal/scenarios/dataplane` | Direct endpoint control, plain-bridge ceiling baseline, control-path independence, chain rule-hit verification, and vector-derived ratio checks |

## Build and test

```sh
make -C hwtest build
make -C hwtest test
```

## Design note on existing tools

Ondatra from OpenConfig uses the same split between a testbed file and a device binding. `hwtest` adopts that separation between the private lab file (stored in `mwan-bf2-poc`) and the test plan, without adopting the Ondatra framework itself.

## Remaining work before first hardware run

1. Add the gRPC `.proto` service and `golang.org/x/crypto/ssh` Unix-socket tunnel implementation behind `internal/transport` (requires `hwtest/go.mod` and `hwtest/go.sum` CI wiring approval).
2. Add the local Linux `netns` integration test running the controller, both agents, a short traffic step with injected packet loss, and cleanup on one machine without a card.
3. Obtain explicit operator approval before running the calibration steps against `poweredge` and the BlueField-2 card.
