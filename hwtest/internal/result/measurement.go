// Package result defines three-state measurements, check outcomes, run
// identity hashes, and cache-reuse rules for hardware test reports.
//
// Example:
//
//	An empty DPDK xstats file produces a Measurement with State
//	StateNotMeasured and a nil Value pointer so it can never be treated as
//	zero drops.
package result

import (
	"errors"
	"fmt"
	"log/slog"
)

// State represents whether a measurement was actually read.
type State string

const (
	// StateMeasured indicates the source returned a valid numeric reading.
	StateMeasured State = "measured"
	// StateNotMeasured indicates the source was absent, empty, or failed.
	StateNotMeasured State = "not_measured"
	// StateNotApplicable indicates the metric does not apply to this step.
	StateNotApplicable State = "not_applicable"
)

// Unit identifies the physical unit stored with a measurement.
type Unit string

const (
	// UnitPackets counts individual Ethernet or IP packets.
	UnitPackets Unit = "packets"
	// UnitBytes counts payload or wire bytes.
	UnitBytes Unit = "bytes"
	// UnitBPS measures bit rate in bits per second.
	UnitBPS Unit = "bps"
	// UnitPPS measures packet rate in packets per second.
	UnitPPS Unit = "pps"
	// UnitPercent expresses a percentage from 0 to 100.
	UnitPercent Unit = "percent"
	// UnitFlows counts datapath or hardware offloaded flows.
	UnitFlows Unit = "flows"
	// UnitMilliSec measures elapsed time in milliseconds.
	UnitMilliSec Unit = "ms"
	// UnitSeconds measures elapsed time in seconds.
	UnitSeconds Unit = "s"
	// UnitCelsius measures hardware temperature in degrees Celsius.
	UnitCelsius Unit = "celsius"
	// UnitCount counts dimensionless discrete events.
	UnitCount Unit = "count"
	// UnitDimension expresses a unitless ratio.
	UnitDimension Unit = "ratio"
)

var (
	errMeasuredNilValue = errors.New("measured value cannot be nil")
	errUnmeasuredValue  = errors.New("non-measured state cannot carry a numeric value")
	errMissingUnit      = errors.New("measurement unit is required")
)

// Measurement stores one counter or metric together with its state and unit.
type Measurement struct {
	Name   string   `json:"name"`
	State  State    `json:"state"`
	Value  *float64 `json:"value,omitempty"`
	Unit   Unit     `json:"unit"`
	Source string   `json:"source,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// Measured creates a valid measured reading with its unit.
//
// It copies value onto its own pointer so callers cannot mutate the stored
// measurement after creation.
//
// Example:
//
//	{"name":"p0_rx_packets","state":"measured","value":1000,
//	"unit":"packets","source":"ethtool"}
func Measured(name string, value float64, unit Unit, source string) Measurement {
	copyValue := value

	return Measurement{
		Name:   name,
		State:  StateMeasured,
		Value:  &copyValue,
		Unit:   unit,
		Source: source,
		Reason: "",
	}
}

// NotMeasured creates a measurement with no numeric value and an explicit
// reason explaining why the source could not be read.
//
// It sets State to StateNotMeasured and Value to nil so missing counters are
// never treated as zero.
//
// Example:
//
//	{"name":"dpdk_rx_missed","state":"not_measured","unit":"packets",
//	"source":"dpdk_xstats.json","reason":"file is empty"}
func NotMeasured(name string, unit Unit, source string, reason string) Measurement {
	return Measurement{
		Name:   name,
		State:  StateNotMeasured,
		Value:  nil,
		Unit:   unit,
		Source: source,
		Reason: reason,
	}
}

// NotApplicable creates a measurement that does not apply to a step.
//
// It stores StateNotApplicable with a nil Value pointer and records why the
// metric is omitted for the current scenario.
//
// Example:
//
//	{"name":"dpdk_oob","state":"not_applicable","unit":"packets",
//	"reason":"plain linux bridge step"}
func NotApplicable(name string, unit Unit, reason string) Measurement {
	return Measurement{
		Name:   name,
		State:  StateNotApplicable,
		Value:  nil,
		Unit:   unit,
		Source: "",
		Reason: reason,
	}
}

// Validate enforces the invariant that only measured values carry numbers.
//
// It rejects empty units, StateMeasured entries with a nil Value pointer, and
// non-measured entries with a numeric Value pointer.
//
// Example:
//
//	{"name":"dpdk_oob","state":"not_measured","value":0,"unit":"packets"}
//	returns "non-measured state cannot carry a numeric value".
func (m Measurement) Validate() error {
	if m.Unit == "" {
		slog.Warn("measurement missing unit", "name", m.Name)

		return fmt.Errorf("%s: %w", m.Name, errMissingUnit)
	}

	if m.State == StateMeasured && m.Value == nil {
		slog.Warn("measured entry has nil value", "name", m.Name)

		return fmt.Errorf("%s: %w", m.Name, errMeasuredNilValue)
	}

	if m.State != StateMeasured && m.Value != nil {
		slog.Warn("non-measured entry has numeric value", "name", m.Name, "state", m.State)

		return fmt.Errorf("%s: %w", m.Name, errUnmeasuredValue)
	}

	return nil
}
