//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"
)

var (
	errProgramLacksClassifierID = errors.New("current NPTv6 program lacks a classifier identity")
	errPolicyMapLacksID         = errors.New("current NPTv6 policy map lacks an identity")
	errProgramWrongPolicyMap    = errors.New(
		"current NPTv6 program does not reference its exact policy map",
	)
)

// ReadNativeProgramID verifies during filter installation that program is a
// loaded SchedCLS classifier referencing policies as its sole policy map.
//
// It queries kernel eBPF metadata for both program and policies without
// modifying kernel state. It returns the kernel program ID when the
// classifier type and map ID match, or logs a warning and returns an error
// otherwise.
//
// For example, before attaching npt_egress to enwan0:
//
//   - Matching SchedCLS program and policies map ID: returns the program ID.
//   - Mismatched map reference: logs a warning and refuses tc attachment.
func ReadNativeProgramID(program *ebpf.Program, policies *ebpf.Map) (uint32, error) {
	programID, err := readNativeProgramID(program, policies)
	if err != nil {
		slog.Warn(
			"native NPT program identity read failed",
			"program_fd",
			program.FD(),
			"policy_map_fd",
			policies.FD(),
			"err",
			err,
		)
	}

	return programID, err
}

func readNativeProgramID(program *ebpf.Program, policies *ebpf.Map) (uint32, error) {
	info, err := program.Info()
	if err != nil {
		slog.Warn("npt: inspect program info failed", "err", err)

		return 0, fmt.Errorf("inspect current NPTv6 program: %w", err)
	}

	identity, available := info.ID()
	if !available || info.Type != ebpf.SchedCLS {
		return 0, errProgramLacksClassifierID
	}

	mapInfo, err := policies.Info()
	if err != nil {
		slog.Warn("npt: inspect policy map info failed", "err", err)

		return 0, fmt.Errorf("inspect current NPTv6 policy map: %w", err)
	}

	mapID, available := mapInfo.ID()
	if !available {
		return 0, errPolicyMapLacksID
	}

	maps, available := info.MapIDs()
	if !available || len(maps) != 1 || maps[0] != mapID {
		return 0, errProgramWrongPolicyMap
	}

	return uint32(identity), nil
}
