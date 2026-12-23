package ovs

// Bridge setup can check OpenFlow expressions using temporary port numbers.
// Rule compilation uses the same parser with the numbers OVS assigns. For
// example, Output "wan-a" encodes an output action for port 5.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

type expressionType int

const (
	matchExpression expressionType = iota
	instructionExpression
	bucketExpression
)

var (
	errTextNUL    = errors.New("OpenFlow expressions and port names cannot contain NUL")
	errExpression = errors.New("invalid OpenFlow expression entry")
)

func validateExpressions(ctx context.Context, config ovsconfig.Config) error {
	return validateCompiledRules(ctx, config, false)
}

func validateCompiledRules(
	ctx context.Context,
	config ovsconfig.Config,
	checkDuplicates bool,
) error {
	if config.OpenFlow == nil {
		return nil
	}

	// Before bridge creation, OVS has not assigned the configured ports their numbers.
	numbers := make(map[string]uint32, len(config.Ports))
	for index, port := range config.Ports {
		numbers[port.Name] = uint32(index + 1)
	}

	seen := make(map[flowIdentity][]ovsconfig.Flow, len(config.OpenFlow.Flows))

	for _, flow := range config.OpenFlow.Flows {
		if flow.Match.IsEmpty() && len(flow.Actions) == 0 {
			continue
		}

		compiled, err := marshalFlow(ctx, flow, numbers)
		if err != nil {
			slog.ErrorContext(ctx, "Invalid OpenFlow rule", "rule", flow.Name, "err", err)

			return fmt.Errorf("compile OpenFlow rule %q: %w", flow.Name, err)
		}

		if !checkDuplicates {
			continue
		}

		key, err := ruleKey(0, compiled.TableId, compiled.Priority, compiled.Match, nil)
		if err != nil {
			slog.ErrorContext(ctx, "Encode OpenFlow rule identity", "rule", flow.Name, "err", err)

			return fmt.Errorf("encode match for OpenFlow rule %q: %w", flow.Name, err)
		}

		if err := checkFlowDuplicate(ctx, seen, flow, key.identity); err != nil {
			return err
		}
	}

	for _, group := range config.OpenFlow.Groups {
		for _, bucket := range group.Buckets {
			if _, err := compileBucket(group, bucket, numbers); err != nil {
				slog.ErrorContext(
					ctx,
					"Invalid OpenFlow bucket",
					"group",
					group.ID,
					"bucket",
					bucket.ID,
					"err",
					err,
				)

				return fmt.Errorf(
					"compile OpenFlow group %d bucket %d: %w",
					group.ID,
					bucket.ID,
					err,
				)
			}
		}
	}

	return nil
}

func marshalMatchFields(match *ovsconfig.Match, numbers map[string]uint32) ([][]byte, error) {
	expression, err := renderMatch(match)
	if err != nil {
		return nil, err
	}

	return marshalTextFields(matchExpression, expression, numbers)
}

func marshalActionFields(
	kind expressionType,
	actions []ovsconfig.Action,
	numbers map[string]uint32,
) ([][]byte, error) {
	expression, err := renderActions(actions)
	if err != nil {
		return nil, err
	}

	return marshalTextFields(kind, expression, numbers)
}

func marshalTextFields(
	kind expressionType,
	expression string,
	numbers map[string]uint32,
) ([][]byte, error) {
	data, err := marshalText(kind, expression, numbers)
	if err != nil {
		return nil, err
	}

	var fields [][]byte

	for len(data) > 0 {
		if len(data) < oxmHeaderSize {
			return nil, errFlowSize
		}

		length := int(binary.BigEndian.Uint16(data[2:4]))
		if kind == matchExpression {
			length = oxmHeaderSize + int(data[3])
		}

		if length < oxmHeaderSize || length > len(data) {
			return nil, errFlowSize
		}

		fields = append(fields, data[:length])
		data = data[length:]
	}

	return fields, nil
}
