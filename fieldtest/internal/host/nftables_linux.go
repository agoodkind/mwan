//go:build linux

package host

// Linux netlink implementation for "inet fieldtest_fault" packet-drop rules
// using github.com/google/nftables without shelling out.
//
// Example:
//
//	InstallDropRule("isp", "nic1", 5) creates inet table "fieldtest_fault",
//	drops the first 5 UDP packets arriving on nic1, and deletes the table
//	when the returned cleanup callback runs.

import (
	"fmt"
	"log/slog"
	"math"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netns"
)

const (
	faultChainName  = "drop_input"
	udpProtoPayload = uint8(syscall.IPPROTO_UDP)
)

// InstallDropRule creates table "inet fieldtest_fault"
// inside namespace nsName to drop count UDP packets
// arriving on iface, returning a cleanup callback.
//
// Callstack: fault > [host]
//
// Called by:
//
//	DropPacketsFault.Apply (fault/fault.go)
//
// What it does:
//  1. Opens a netlink nftables connection inside nsName.
//  2. Creates inet table "fieldtest_fault" and input
//     chain dropping count matching UDP packets on iface.
//  3. Returns a cleanup closure that deletes the table.
//
// Example:
//
//	Input: nsName="isp", iface="nic1", count=5
//	Table created: "inet fieldtest_fault"
func InstallDropRule(nsName string, iface string, count int) (func() error, error) {
	if count <= 0 || uint64(count) > math.MaxUint32 {
		slog.Error("invalid nft drop count", "count", count, "err", ErrInvalidDropCount)

		return nil, fmt.Errorf("%w: got %d", ErrInvalidDropCount, count)
	}

	burst := uint32(count)

	conn, closeNS, err := openNFTConn(nsName)
	if err != nil {
		return nil, err
	}
	defer closeNS()

	table := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   FaultTableName,
	})
	policy := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{
		Name:     faultChainName,
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &policy,
	})

	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     append([]byte(iface), 0),
			},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{udpProtoPayload},
			},
			&expr.Limit{
				Type:  expr.LimitTypePkts,
				Rate:  uint64(count),
				Burst: burst,
				Unit:  expr.LimitTimeHour,
			},
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})

	if err := conn.Flush(); err != nil {
		slog.Error("flush nft fault rule failed", "ns", nsName, "iface", iface, "err", err)

		return nil, fmt.Errorf("install nft drop rule in %s: %w", nsName, err)
	}

	return func() error {
		return ClearFaultTable(nsName)
	}, nil
}

// ClearFaultTable removes table "inet fieldtest_fault"
// from namespace nsName if present.
//
// Callstack: restore > [host]
//
// Called by:
//
//	InstallDropRule cleanup closure (nft_linux.go)
//	Runner.Restore (harness/executor.go)
//
// What it does:
//  1. Opens an nftables connection in nsName.
//  2. Deletes inet table "fieldtest_fault" when found.
//
// Example:
//
//	mwan-fieldtest restore clears any leftover
//	fieldtest_fault table from probe and isp.
func ClearFaultTable(nsName string) error {
	conn, closeNS, err := openNFTConn(nsName)
	if err != nil {
		return err
	}
	defer closeNS()

	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		slog.Error("list nft tables failed", "ns", nsName, "err", err)

		return fmt.Errorf("list nft tables in %s: %w", nsName, err)
	}

	found := false

	for _, table := range tables {
		if table.Name == FaultTableName {
			conn.DelTable(table)
			found = true
		}
	}

	if !found {
		return nil
	}

	if err := conn.Flush(); err != nil {
		slog.Error("delete nft fault table failed", "ns", nsName, "err", err)

		return fmt.Errorf("delete nft table %s in %s: %w", FaultTableName, nsName, err)
	}

	return nil
}

func openNFTConn(nsName string) (*nftables.Conn, func(), error) {
	nsHandle, err := netns.GetFromName(nsName)
	if err != nil {
		slog.Error("open netns for nft failed", "ns", nsName, "err", err)

		return nil, nil, fmt.Errorf("open namespace %s: %w", nsName, err)
	}

	conn, err := nftables.New(nftables.WithNetNSFd(int(nsHandle)))
	if err != nil {
		_ = nsHandle.Close()
		slog.Error("open nftables netlink conn failed", "ns", nsName, "err", err)

		return nil, nil, fmt.Errorf("open nftables conn in %s: %w", nsName, err)
	}

	return conn, func() {
		_ = nsHandle.Close()
	}, nil
}
