package ovs

import (
	"encoding/binary"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/ovsconfig"
)

// MarshalMatchFields renders a match expression and parses it into OXM wire
// field slices using parser.
//
// Example:
//
//	Input:  parser, match for in_port=p0, ports map
//	Output: OXM wire field slices
func MarshalMatchFields(
	parser FlowParser,
	match *ovsconfig.Match,
	numbers map[string]uint32,
) ([][]byte, error) {
	expression, err := renderMatch(match)
	if err != nil {
		return nil, err
	}

	return MarshalTextFields(parser, MatchExpression, expression, numbers)
}

// MarshalActionFields renders actions and parses them into OpenFlow action or
// instruction wire slices using parser.
//
// Example:
//
//	Input:  parser, InstructionExpression, actions outputting to port p0
//	Output: OpenFlow instruction wire slices
func MarshalActionFields(
	parser FlowParser,
	kind ExpressionType,
	actions []ovsconfig.Action,
	numbers map[string]uint32,
) ([][]byte, error) {
	expression, err := renderActions(actions)
	if err != nil {
		return nil, err
	}

	return MarshalTextFields(parser, kind, expression, numbers)
}

// MarshalTextFields parses expression with parser and splits the resulting
// OpenFlow wire bytes into individual length-prefixed entries.
//
// Example:
//
//	Input:  parser, MatchExpression, "in_port=p0", ports map
//	Output: slice of length-prefixed OXM wire byte slices
func MarshalTextFields(
	parser FlowParser,
	kind ExpressionType,
	expression string,
	numbers map[string]uint32,
) ([][]byte, error) {
	data, err := parser.MarshalText(kind, expression, numbers)
	if err != nil {
		slog.Warn("OpenFlow expression parse failed", "expression", expression, "err", err)

		return nil, fmt.Errorf("parse OpenFlow expression: %w", err)
	}

	var fields [][]byte

	for len(data) > 0 {
		if len(data) < OXMHeaderSize {
			return nil, ErrFlowSize
		}

		length := int(binary.BigEndian.Uint16(data[2:4]))
		if kind == MatchExpression {
			length = OXMHeaderSize + int(data[3])
		}

		if length < OXMHeaderSize || length > len(data) {
			return nil, ErrFlowSize
		}

		fields = append(fields, data[:length])
		data = data[length:]
	}

	return fields, nil
}
