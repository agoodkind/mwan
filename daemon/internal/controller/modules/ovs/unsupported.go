//go:build !linux || !cgo

package ovs

// On builds without Linux or cgo, these functions report that OpenFlow
// expressions require a Linux build with libopenvswitch. Expression parsing,
// flow validation, and action inspection all return that error.

import (
	"errors"
	"net/netip"
)

var errTextPlatform = errors.New("OpenFlow expressions require a Linux build with libopenvswitch")

func validateFlowWire(_ []byte) error {
	return errTextPlatform
}

func marshalText(_ expressionType, _ string, _ map[string]uint32) ([]byte, error) {
	return nil, errTextPlatform
}

func findGroupReference(_ []byte, _ []uint32) (uint32, error) {
	return 0, errTextPlatform
}

func inspectActions(_ []byte, _ bool, _ *[256]byte) (bucketProgram, error) {
	return bucketProgram{}, errTextPlatform
}

func marshalCTFlush(_ uint16, _ netip.Addr, _ bool) ([]byte, error) {
	return nil, errTextPlatform
}

func extractCTNAT(_ []byte, _ bool) ([]ctNATBinding, error) {
	return nil, errTextPlatform
}

type deleteLearnedTarget struct {
	tableID uint8
	cookie  uint64
}

func extractDeleteLearned(_ []byte) ([]deleteLearnedTarget, error) {
	return nil, errTextPlatform
}
