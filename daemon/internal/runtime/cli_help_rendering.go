package runtime

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/daemon/internal/present"
)

const fullHelpTemplate = `{{with (or .Long .Short)}}{{. | trimTrailingWhitespaces}}

{{end}}Usage:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if .Aliases}}

Aliases:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

Examples:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

Available Commands:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Flags:
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Global Flags:
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}
`

var errEmptyConfigPath = errors.New("--config requires a nonempty configuration path")

func addHelpCommand(root *cobra.Command) {
	root.InitDefaultHelpCmd()

	for _, command := range root.Commands() {
		if command.Name() == "help" {
			command.Long = "Print help for a command path. Omit the path to print the root help."
			command.Example = "  mwan-daemon help run\n  mwan-daemon help check-network"

			return
		}
	}
}

func installHelpRendering(command *cobra.Command, started *bool, boundary func(string)) {
	command.SetUsageTemplate(fullHelpTemplate)
	command.SetHelpTemplate(`{{.UsageString}}`)
	command.SilenceUsage = false
	validate := command.PreRunE

	command.PreRunE = func(current *cobra.Command, arguments []string) error {
		if option := current.Flags().Lookup("config"); option != nil && option.Changed &&
			option.Value.String() == "" {
			return errEmptyConfigPath
		}

		if _, err := present.ResolveFormat(current); err != nil {
			slog.Warn("cli: resolve output format failed", "err", err)

			return fmt.Errorf("resolve output format: %w", err)
		}

		if validate != nil {
			return validate(current, arguments)
		}

		return nil
	}
	for _, child := range command.Commands() {
		installHelpRendering(child, started, boundary)
	}

	if command.RunE != nil {
		execute := command.RunE
		command.RunE = func(current *cobra.Command, arguments []string) error {
			*started = true
			current.SilenceUsage = true
			if current.Parent() != nil && !current.HasSubCommands() {
				top := current
				for top.Parent() != nil && top.Parent().Parent() != nil {
					top = top.Parent()
				}

				verbose := current.Flags().Lookup("verbose")
				if verbose == nil || verbose.Value.String() == "true" {
					boundary(top.Name())
				}
			}

			return execute(current, arguments)
		}
	}
}
