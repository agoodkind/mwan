package wanstate

// Card metrics snapshot storage keeps the latest card, switch, offload, and
// daemon telemetry sample in Store so RESTCONF and gRPC handlers can read a
// consistent copy outside the polling goroutine.
//
// Example:
//
//	Input:  cardmetrics Snapshot for bridge br-wan with sample sequence 4
//	Output: Store.Snapshot().CardMetrics returns a deep copy of sequence 4

import (
	"encoding/json"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

// SetCardMetrics replaces the stored card metrics snapshot with a deep copy
// of snapshot, or clears it when snapshot is nil.
//
// Example:
//
//	Input:  Snapshot with bridge "br-wan" and sample sequence 12
//	Output: subsequent Snapshot calls expose an isolated copy of sequence 12
func (s *Store) SetCardMetrics(snapshot *cardmetrics.Snapshot) {
	copied := cloneCardMetrics(snapshot)
	s.mu.Lock()
	s.cardMetrics = copied
	s.mu.Unlock()
}

// RecordTable0Refresh increments the monotonic count of completed OpenFlow
// table-0 tunnel neighbor refreshes.
//
// Example:
//
//	Input:  OVS worker completes a table-0 refresh after a tunnel peer MAC changes
//	Output: Table0RefreshCount increases by 1
func (s *Store) RecordTable0Refresh() {
	s.table0RefreshCount.Add(1)
}

// Table0RefreshCount returns the monotonic count of completed OpenFlow
// table-0 tunnel neighbor refreshes recorded since daemon start.
//
// Example:
//
//	Input:  two completed table-0 tunnel refreshes
//	Output: returns 2
func (s *Store) Table0RefreshCount() uint64 {
	return s.table0RefreshCount.Load()
}

func cloneCardMetrics(snapshot *cardmetrics.Snapshot) *cardmetrics.Snapshot {
	if snapshot == nil {
		return nil
	}

	encoded, err := json.Marshal(snapshot)
	if err != nil {
		slog.Warn("wanstate: encode card metrics snapshot failed", "err", err)
		copied := *snapshot

		return &copied
	}

	var cloned cardmetrics.Snapshot
	if err := json.Unmarshal(encoded, &cloned); err != nil {
		slog.Warn("wanstate: decode card metrics snapshot failed", "err", err)
		copied := *snapshot

		return &copied
	}

	return &cloned
}
