package gateway

// A hardware entry can still send packets to software. For example, a flow
// with offloaded:yes and partial_offload_packets:3 used the CPU for three
// packets. A test must verify that distinction after traffic stops.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errDatapathEvidence = errors.New("missing or invalid OVS flow evidence")

// InspectOffload checks individual flows once after traffic stops. A full
// listing during traffic can stall the switch for seconds at high load.
//
// Example:
//
//	A flow with actions:drop and ten packets counts as a stuck drop.
func (c *Client) InspectOffload(ctx context.Context, sample *runner.CardMetricsSample) error {
	dump, err := c.DumpDatapathFlows(ctx)
	if err != nil {
		return err
	}

	return applyFlowEvidence(sample, dump)
}

func applyFlowEvidence(sample *runner.CardMetricsSample, dump string) error {
	var total, offloaded uint64
	var drops uint32

	for raw := range strings.Lines(dump) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "flow-dump from ") {
			continue
		}

		fields, action, ok := strings.Cut(line, "actions:")
		if !ok || action == "" {
			return errDatapathEvidence
		}

		flow, err := parseFlowEvidence(fields)
		if err != nil {
			return err
		}

		total++
		if flow.hardware && !flow.partial {
			offloaded++
		}

		action, _, _ = strings.Cut(action, ", dp-extra-info:")
		if flow.packets && strings.TrimSpace(action) == "drop" {
			drops++
		}
	}

	if total == 0 {
		return errDatapathEvidence
	}

	sample.DPFlowsTotal = total
	sample.DPFlowsOffloaded = offloaded
	sample.DPFlowsSoftware = total - offloaded
	sample.StuckDropFlows = drops
	sample.DPFlowsOffloadedMeasured = true
	sample.StuckDropFlowsMeasured = true

	return nil
}

type flowEvidence struct {
	packets  bool
	partial  bool
	hardware bool
}

type flowCounter string

const (
	flowHardware flowCounter = "offloaded"
	flowPackets  flowCounter = "packets"
	flowPartial  flowCounter = "partial_offload_packets"
)

func parseFlowEvidence(fields string) (flowEvidence, error) {
	var flow flowEvidence
	var seenPackets bool

	for field := range strings.SplitSeq(fields, ", ") {
		key, raw, _ := strings.Cut(field, ":")
		switch flowCounter(key) {
		case flowHardware:
			flow.hardware = raw == "yes"
		case flowPackets, flowPartial:
			value, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				slog.Error("Invalid OVS packet count", "field", key, "err", err)

				return flow, fmt.Errorf("%w: %s: %w", errDatapathEvidence, key, err)
			}

			if flowCounter(key) == flowPackets {
				seenPackets = true
				flow.packets = value > 0
			} else {
				flow.partial = value > 0
			}
		}
	}

	if !seenPackets {
		return flow, errDatapathEvidence
	}

	return flow, nil
}
