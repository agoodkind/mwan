.DEFAULT_GOAL := help

define HELP_TEXT
Run make in a module directory.

  proto/ contains the goodkind.io/mwan/proto module.
  Run make -C proto generate to lint and generate protobuf code.
  core/ contains the goodkind.io/mwan/core module.
  Run make -C core test to execute unit tests for shared Go packages without cgo.
  install/ contains the goodkind.io/mwan/install module.
  Run make -C install build to check static systemd, sysctl, and sysrepo files.
  packaging/ contains the goodkind.io/mwan/packaging module.
  Run make -C packaging build to compile the wanconfigstack binary.
  cli/ contains the goodkind.io/mwan/cli module.
  Run make -C cli build to compile the mwan-cli binary.
  daemon/ contains the goodkind.io/mwan/daemon module.
  Run make -C daemon build to compile the mwan-daemon binary.
  provider/ contains the goodkind.io/mwan/provider module.
  Run make -C provider build to compile the OpenTofu provider.
  fieldtest/ contains the goodkind.io/mwan/fieldtest module.
  Run make -C fieldtest build to compile the mwan-fieldtest binary.
  monitoring/ contains the mwan-monitoring Rust workspace.
  Run make -C monitoring build to compile the mwan-monitoring binary.

Run make -C <dir> help to list targets for a module.
endef
export HELP_TEXT

.PHONY: help
help:
	@printf '%s\n' "$$HELP_TEXT"
	@exit 1

%:
	@printf '%s\n' "$$HELP_TEXT"
	@exit 1
