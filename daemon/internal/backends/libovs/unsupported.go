//go:build !linux || !cgo

// Package libovs implements core/ovs.FlowParser using libopenvswitch via cgo.
package libovs

import (
	"errors"
	"net/netip"

	"goodkind.io/mwan/core/ovs"
)

var errTextPlatform = errors.New("OpenFlow expressions require a Linux build with libopenvswitch")

var _ ovs.FlowParser = Parser{}

// Parser returns errTextPlatform on builds without Linux and cgo.
type Parser struct{}

// New constructs a non-Linux FlowParser stub.
func New() Parser {
	return Parser{}
}

// ValidateFlowWire returns errTextPlatform outside Linux cgo builds.
func (Parser) ValidateFlowWire(_ []byte) error {
	return errTextPlatform
}

// MarshalText returns errTextPlatform outside Linux cgo builds.
func (Parser) MarshalText(_ ovs.ExpressionType, _ string, _ map[string]uint32) ([]byte, error) {
	return nil, errTextPlatform
}

// FindGroupReference returns errTextPlatform outside Linux cgo builds.
func (Parser) FindGroupReference(_ []byte, _ []uint32) (uint32, error) {
	return 0, errTextPlatform
}

// InspectActions returns errTextPlatform outside Linux cgo builds.
func (Parser) InspectActions(_ []byte, _ bool, _ *[256]byte) (ovs.BucketProgram, error) {
	return ovs.BucketProgram{}, errTextPlatform
}

// MarshalCTFlush returns errTextPlatform outside Linux cgo builds.
func (Parser) MarshalCTFlush(_ uint16, _ netip.Addr, _ bool) ([]byte, error) {
	return nil, errTextPlatform
}

// ExtractCTNAT returns errTextPlatform outside Linux cgo builds.
func (Parser) ExtractCTNAT(_ []byte, _ bool) ([]ovs.CTNATBinding, error) {
	return nil, errTextPlatform
}

// ExtractDeleteLearned returns errTextPlatform outside Linux cgo builds.
func (Parser) ExtractDeleteLearned(_ []byte) ([]ovs.DeleteLearnedTarget, error) {
	return nil, errTextPlatform
}
