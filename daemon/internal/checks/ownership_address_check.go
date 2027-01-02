package checks

// Network and address checks validate WANCONFIG documents and verify mapped
// external addresses on host interfaces.
//
// Example:
//
//	Running mwan-daemon check-network network.json schema returns a
//	NetworkCheckReport with provider counts and any rejected provider errors.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/networkjson"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	// ExitCheckUsage is the sysexits(3) EX_USAGE exit code returned when a
	// check subcommand receives invalid arguments.
	ExitCheckUsage = 64

	exitCheckOK           = 0
	exitCheckFailed       = 1
	gatewayHostPrefixBits = 32
)

// OwnedAddressStatus records whether one mapped external address is present on
// its configured interface.
type OwnedAddressStatus struct {
	Address   string `json:"address"`
	Interface string `json:"interface"`
	State     string `json:"state"`
}

// OwnedAddressesReport holds the structured result of check-owned-addresses.
type OwnedAddressesReport struct {
	OK        bool                 `json:"ok"`
	Present   int                  `json:"present"`
	Missing   int                  `json:"missing"`
	Addresses []OwnedAddressStatus `json:"addresses"`
	Error     string               `json:"error,omitempty"`
}

// WriteText writes per-address presence lines and the summary or error line.
//
// Example:
//
//	Writing a report with one present and one missing address emits each
//	"owned address <addr> on <iface>: <state>" line followed by
//	"owned addresses: 1 present, 1 missing".
func (report OwnedAddressesReport) WriteText(output io.Writer) error {
	for _, item := range report.Addresses {
		if _, err := fmt.Fprintf(
			output,
			"owned address %s on %s: %s\n",
			item.Address,
			item.Interface,
			item.State,
		); err != nil {
			slog.Warn("check-owned-addresses: write address line failed", "err", err)

			return fmt.Errorf("write owned address line: %w", err)
		}
	}

	if report.Error != "" {
		if _, err := fmt.Fprintln(output, report.Error); err != nil {
			slog.Warn("check-owned-addresses: write error line failed", "err", err)

			return fmt.Errorf("write owned address error: %w", err)
		}

		return nil
	}

	if _, err := fmt.Fprintf(
		output,
		"owned addresses: %d present, %d missing\n",
		report.Present,
		report.Missing,
	); err != nil {
		slog.Warn("check-owned-addresses: write summary failed", "err", err)

		return fmt.Errorf("write owned address summary: %w", err)
	}

	return nil
}

// TableHeaders returns CSV and TSV column names for OwnedAddressesReport.
//
// Example:
//
//	["address", "interface", "state"]
func (OwnedAddressesReport) TableHeaders() []string {
	return []string{"address", "interface", "state"}
}

// TableRows returns one tabular row per checked owned address.
//
// Example:
//
//	[["203.0.113.3", "wan0", "present"], ["203.0.113.4", "wan0", "missing"]]
func (report OwnedAddressesReport) TableRows() [][]string {
	rows := make([][]string, 0, len(report.Addresses))
	for _, item := range report.Addresses {
		rows = append(rows, []string{item.Address, item.Interface, item.State})
	}

	return rows
}

// ProviderError records one rejected provider entry from WANCONFIG validation.
type ProviderError struct {
	Interface string `json:"interface"`
	Provider  string `json:"provider,omitempty"`
	Error     string `json:"error"`
}

// NetworkCheckReport holds the structured result of check-network.
type NetworkCheckReport struct {
	OK             bool            `json:"ok"`
	Providers      int             `json:"providers"`
	Rejected       int             `json:"rejected"`
	Error          string          `json:"error,omitempty"`
	ProviderErrors []ProviderError `json:"provider_errors,omitempty"`
}

// WriteText writes rejected provider details and the validation summary line.
//
// Example:
//
//	Writing a valid report with three providers emits
//	"network configuration: 3 providers, 0 rejected".
func (report NetworkCheckReport) WriteText(output io.Writer) error {
	if report.Error != "" {
		if _, err := fmt.Fprintf(
			output,
			"network configuration rejected: %s\n",
			report.Error,
		); err != nil {
			slog.Warn("check-network: write error line failed", "err", err)

			return fmt.Errorf("write network check error: %w", err)
		}

		return nil
	}

	for _, item := range report.ProviderErrors {
		if _, err := fmt.Fprintf(
			output,
			"provider entry rejected: interface %s: %s\n",
			item.Interface,
			item.Error,
		); err != nil {
			slog.Warn("check-network: write provider rejection failed", "err", err)

			return fmt.Errorf("write provider rejection: %w", err)
		}
	}

	if _, err := fmt.Fprintf(
		output,
		"network configuration: %d providers, %d rejected\n",
		report.Providers,
		report.Rejected,
	); err != nil {
		slog.Warn("check-network: write summary failed", "err", err)

		return fmt.Errorf("write network check summary: %w", err)
	}

	return nil
}

// TableHeaders returns CSV and TSV column names for NetworkCheckReport.
//
// Example:
//
//	["ok", "providers", "rejected", "error"]
func (NetworkCheckReport) TableHeaders() []string {
	return []string{"ok", "providers", "rejected", "error"}
}

// TableRows returns one tabular summary row for NetworkCheckReport.
//
// Example:
//
//	[["true", "3", "0", ""]]
func (report NetworkCheckReport) TableRows() [][]string {
	errorText := report.Error
	if errorText == "" && len(report.ProviderErrors) > 0 {
		parts := make([]string, 0, len(report.ProviderErrors))
		for _, item := range report.ProviderErrors {
			parts = append(parts, fmt.Sprintf("%s: %s", item.Interface, item.Error))
		}

		errorText = strings.Join(parts, "; ")
	}

	return [][]string{
		{
			strconv.FormatBool(report.OK),
			strconv.Itoa(report.Providers),
			strconv.Itoa(report.Rejected),
			errorText,
		},
	}
}

type gatewayCheckDeps struct {
	loadNetwork     func() (*networkjson.Config, error)
	loadNetworkFrom func(string, string) (*networkjson.Config, error)
	listAddrs       func(context.Context, *slog.Logger, string) ([]netstate.CurrentAddr, error)
}

func runCheckOwnedAddresses(ctx context.Context) (OwnedAddressesReport, int) {
	return checkOwnedAddresses(ctx, newGatewayCheckDeps())
}

func runCheckNetwork(ctx context.Context, path string, schemaDir string) (NetworkCheckReport, int) {
	return checkNetwork(ctx, newGatewayCheckDeps(), path, schemaDir)
}

func newGatewayCheckDeps() gatewayCheckDeps {
	return gatewayCheckDeps{
		loadNetwork: func() (*networkjson.Config, error) {
			return networkload.Load(networkjson.DefaultPath, networkjson.DefaultSchemaDir)
		},
		loadNetworkFrom: networkload.Load,
		listAddrs:       nlbackend.ListAddrs,
	}
}

func checkOwnedAddresses(ctx context.Context, deps gatewayCheckDeps) (OwnedAddressesReport, int) {
	log := slog.With("component", "mwan-daemon", "op", "checkOwnedAddresses")
	report := OwnedAddressesReport{
		OK:        false,
		Present:   0,
		Missing:   0,
		Addresses: []OwnedAddressStatus{},
		Error:     "",
	}

	network, err := deps.loadNetwork()
	if err != nil {
		report.Error = fmt.Sprintf("network configuration unreadable: %v", err)

		return report, exitCheckFailed
	}

	for _, name := range slices.Sorted(maps.Keys(network.WAN)) {
		entry := network.WAN[name]
		policy := entry.TranslationV4
		if policy == nil || len(policy.StaticMappings) == 0 {
			continue
		}

		held, err := deps.listAddrs(ctx, log, entry.Iface)
		if err != nil {
			report.Error = fmt.Sprintf("addresses on %s unreadable: %v", entry.Iface, err)

			return report, exitCheckFailed
		}

		externals := make([]netip.Addr, 0, len(policy.StaticMappings))
		for _, mapping := range policy.StaticMappings {
			externals = append(externals, mapping.External)
		}

		owned, err := nlbackend.OnLinkMappedAddresses(held, externals)
		if err != nil {
			report.Error = fmt.Sprintf("addresses on %s unreadable: %v", entry.Iface, err)

			return report, exitCheckFailed
		}

		for _, address := range owned {
			state := "missing"
			if holdsHostAddress(held, address) {
				state = "present"
				report.Present++
			} else {
				report.Missing++
			}

			report.Addresses = append(
				report.Addresses,
				OwnedAddressStatus{
					Address:   address.String(),
					Interface: entry.Iface,
					State:     state,
				},
			)
		}
	}

	if report.Missing > 0 {
		return report, exitCheckFailed
	}

	report.OK = true

	return report, exitCheckOK
}

func checkNetwork(
	ctx context.Context,
	deps gatewayCheckDeps,
	path string,
	schemaDir string,
) (NetworkCheckReport, int) {
	report := NetworkCheckReport{
		OK:             false,
		Providers:      0,
		Rejected:       0,
		Error:          "",
		ProviderErrors: nil,
	}

	loaded, err := deps.loadNetworkFrom(path, schemaDir)
	if err != nil {
		report.Error = err.Error()

		return report, exitCheckFailed
	}

	if loaded.OVS != nil {
		if err := ovs.ValidateConfig(ctx, *loaded.OVS); err != nil {
			report.Error = err.Error()

			return report, exitCheckFailed
		}
	}

	report.Providers = len(loaded.WAN)
	report.Rejected = len(loaded.Rejected)
	if len(loaded.Rejected) > 0 {
		report.ProviderErrors = make([]ProviderError, 0, len(loaded.Rejected))
		for _, rejected := range loaded.Rejected {
			report.ProviderErrors = append(
				report.ProviderErrors,
				ProviderError{
					Interface: rejected.Interface,
					Provider:  rejected.Provider,
					Error:     rejected.Err.Error(),
				},
			)
		}

		return report, exitCheckFailed
	}

	report.OK = true

	return report, exitCheckOK
}

func holdsHostAddress(held []netstate.CurrentAddr, address netip.Addr) bool {
	want := netip.PrefixFrom(address, gatewayHostPrefixBits).String()

	for _, current := range held {
		if current.CIDR == want {
			return true
		}
	}

	return false
}
