.DEFAULT_GOAL := help

define HELP_TEXT
Run make in a module directory.

  proto/ contains the goodkind.io/mwan/proto module.
  Run make -C proto generate to lint and generate protobuf code.
  install/ contains the goodkind.io/mwan/install module.
  Run make -C install build to run quality checks.
  packaging/ contains the goodkind.io/mwan/packaging module.
  Run make -C packaging build to compile the wanconfigstack tool.
  cli/ contains the goodkind.io/mwan/cli module.
  Run make -C cli build to compile the mwan-cli program.
  daemon/ contains the goodkind.io/mwan/daemon module.
  Run make -C daemon build to compile the mwan-daemon program.
  provider/ contains the goodkind.io/mwan/provider module.
  Run make -C provider build to compile the OpenTofu provider.
  fieldtest/ contains the goodkind.io/mwan/fieldtest module.
  Run make -C fieldtest build to compile the mwan-fieldtest program.
  monitoring/ contains the mwan-monitoring Rust workspace.
  Run make -C monitoring build to compile the mwan-monitoring program.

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
