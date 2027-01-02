package runner

// Optional extension interfaces for manual BGP
// route control over gRPC and daemon journal
// inspection over SSH.
//
// Example:
//
//	grpc-manual-bgp-withdraw-announce type-asserts
//	BGPController on Gateway to call WithdrawRoutes
//	and AnnounceRoutes directly.

import "context"

// BGPController triggers manual BGP route
// withdrawal and announcement via mwan-daemon
// gRPC RPCs.
type BGPController interface {
	WithdrawRoutes(ctx context.Context) error
	AnnounceRoutes(ctx context.Context) error
}

// DaemonJournalReader reads recent mwan-daemon
// systemd journal lines from the gateway.
type DaemonJournalReader interface {
	ReadDaemonJournal(ctx context.Context, lines int) (string, error)
}
