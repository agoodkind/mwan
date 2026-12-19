# Engineering standards for mwan

This repository contains two Go modules: `gateway/` (`goodkind.io/mwan/gateway`) for `mwan` and `provider/` (`goodkind.io/mwan/provider`) for its OpenTofu provider. [opnsensectl](https://github.com/agoodkind/opnsensectl) provides separate OPNsense tooling, including its guest daemon. Read [README.md](README.md) for command usage, build commands, and test commands.

## Configure gateway and dataplane behavior

Each `mwan` subcommand composes shared packages in [gateway/internal](gateway/internal) rather than reimplementing configuration loading, notifications, logging, BGP sessions, tracing, or WAN state.

Drive gateway behavior from a YANG-validated network document (`/etc/mwan/network.json`), which validates against [goodkind-mwan-steering.yang](gateway/yangpub/schema/goodkind-mwan-steering.yang). Do not hardcode routing rules, interface roles, or single-router topology assumptions in Go code. Support runtime reload of that network document, and keep both OVS and non-OVS Linux kernel dataplane gateways working.

Load application settings through [gateway/internal/config](gateway/internal/config), which currently reads one TOML file and overlays only `SMTP2GO_API_KEY` from environment variables (with `MWAN_CONFIG` selecting its file path). That environment overlay may change if email notifications move to an external subsystem. Do not read configuration environment variables directly inside individual subcommands. Reject missing required fields at load time rather than substituting default values that fail on real hosts. Read addresses, paths, timeouts, mail addresses, and hostnames from configuration instead of hardcoding them.

## Write clean, current Go code

Read existing source files before modifying them, and do not assume existing code is correct simply because it is already in this repository.

Confirm with an operator whether `mwan` runs in any live deployment before preserving backward compatibility. As of 2026-12-13, `mwan` does not run anywhere in production, so delete obsolete fields, compatibility shims, and removed configuration formats instead. Prefer one source of truth over a compatibility layer, wire each feature into real runtime paths rather than fallback or test-only code, and reconcile related state as soon as a contract requires two values to stay in sync.

Share one Go type whenever two callers need identical data instead of defining bridge or adapter structs that copy fields one by one. Keep configuration loading, business logic, input and output, and flag parsing in separate files so one function does not parse flags and execute business logic together.

Declare environment variable names, prefixes, URLs, and other static strings as named constants at the top of each Go file. Keep generic layers generic, and place provider-specific or platform-specific behavior behind a provider boundary. Preserve exact user-visible values unless an external boundary requires escaping or translation.

Write comments only when they explain intent, invariants, or constraints. Do not write comments that restate code or repeat a function name such as `// Foo does X` above `Foo`.

## Keep builds, Docker, CI, and Make simple

Invoke gateway builds, quality checks, and tests through `make -C gateway <target>` instead of running `docker compose` commands directly. On macOS (Darwin), Make targets start a Linux builder container so Darwin hosts can compile and test Linux-only `libyang` and `libsysrepo` bindings.

Keep Dockerfiles, Compose files, and CI workflows declarative rather than scripting build or test logic inside them. Keep Makefiles clean and limited to short entry points, and avoid shell-script wrappers or long inline `sh -c` commands.

## Test, lint, and verify changes

Lints and quality checks always supersede any implementation plan. Fix every lint finding directly in code. Do not edit lint baseline files to hide findings, do not add `//nolint` directives without explicit operator authorization, do not add synthetic references or marker-method calls to satisfy a reachability tool, and do not write no-op `Close` methods. When fixing preexisting lint findings in a pull request stack, place lint fixes in a separate pull request below any behavioral pull request so reviewers can inspect behavioral changes cleanly.

Put all test assertions inside Go tests rather than in GitHub Actions workflow files. Write tests that verify real contracts and failure modes that motivated each change. Do not add compile-only tests, log-only tests, tests that assert implementation trivia, or tests that encode the history of a removed legacy format.

Keep unit tests fast by using mocks, fake time, and short test-specific timeouts. Give every subprocess and blocking wait an explicit deadline and cleanup routine. Keep real integration suites (`test-netns`, `test-firewall`, `test-protocol-namespace`, and `test-systemd`) for kernel and packet behavior that mocks cannot verify, and run tests fresh on every explicit test invocation.

Run the relevant build, lint, and test gates and verify every referenced file, symbol, commit, and behavior directly before reporting work complete. In the final report, state what changed, which verification gates ran, why any gate could not run, and what residual risk remains.
