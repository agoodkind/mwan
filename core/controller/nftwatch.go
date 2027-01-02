package controller

import (
	"context"
	"log/slog"
	"time"
)

// NFTDeleteEvent identifies a deleted nftables table
// or chain observed by NftWatcher.
type NFTDeleteEvent struct {
	TableName   string
	TableFamily uint8
	ChainName   string
}

// NFTWatchRequest configures Watch on NftWatcher for
// a module that owns nftables tables.
type NFTWatchRequest struct {
	Name       string
	MatchTable func(tableName string, family uint8) bool
	RetryDelay time.Duration
	OnMatch    func(event NFTDeleteEvent)
}

// NftWatcher observes nftables table and chain
// deletions until ctx is canceled.
type NftWatcher interface {
	Watch(
		ctx context.Context,
		log *slog.Logger,
		req NFTWatchRequest,
	)
}
