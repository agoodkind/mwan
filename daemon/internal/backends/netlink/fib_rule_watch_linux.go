//go:build linux

package netlink

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	ruleMonitorTimeoutUsec       = 250000
	ruleMonitorInitialBackoff    = 100 * time.Millisecond
	ruleMonitorBackoffMultiplier = 2
	ruleMonitorMaxBackoff        = 5 * time.Second
	ruleAttrUint8Bytes           = 1
	ruleAttrUint32Bytes          = 4
	ruleAttrUIDRangeBytes        = 8
)

var (
	errRuleMonitorPanic        = errors.New("policy-rule monitor panic")
	errShortRuleHeader         = errors.New("policy-rule header too short")
	errInvalidFwmarkLength     = errors.New("fwmark attribute has invalid length")
	errInvalidProtocolLength   = errors.New("protocol attribute has invalid length")
	errInvalidUIDRangeLength   = errors.New("uid range attribute has invalid length")
	errInvalidNumericAttrLen   = errors.New("numeric policy-rule attribute has invalid length")
	errInvalidRuleSource       = errors.New("invalid policy-rule source")
	errInvalidRuleSourceLength = errors.New("invalid policy-rule source length")
)

// StartRuleMonitor subscribes to Linux RTNLGRP_IPV4_RULE and
// RTNLGRP_IPV6_RULE notifications to detect policy-rule deletions in the
// caller's network namespace.
//
// It invokes handle on each decoded RTM_DELRULE event and emits a Resync
// event after reconnecting a dropped netlink socket until ctx is canceled.
//
// Example:
//
//	Input:  operator runs "ip rule del pref 100" while daemon is running
//	Output: RuleEvent delivered to wanroutes so rule 100 is reinstalled.
func StartRuleMonitor(
	ctx context.Context,
	log *slog.Logger,
	handle func(netstate.RuleEvent),
) error {
	socket, err := subscribeRuleSocket(log)
	if err != nil {
		return err
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"policy-rule monitor panicked",
					"err",
					fmt.Errorf("%w: %v", errRuleMonitorPanic, recovered),
				)
			}
		}()
		runRuleMonitor(ctx, log, handle, socket)
	}()

	return nil
}

func subscribeRuleSocket(log *slog.Logger) (*nl.NetlinkSocket, error) {
	socket, err := nl.Subscribe(
		unix.NETLINK_ROUTE,
		uint(unix.RTNLGRP_IPV4_RULE),
		uint(unix.RTNLGRP_IPV6_RULE),
	)
	if err != nil {
		log.Warn("policy-rule subscribe failed", "err", err)

		return nil, fmt.Errorf("subscribe policy rules: %w", err)
	}

	if err := socket.SetReceiveTimeout(&unix.Timeval{Usec: ruleMonitorTimeoutUsec}); err != nil {
		socket.Close()
		log.Warn("policy-rule timeout setup failed", "err", err)

		return nil, fmt.Errorf("set policy-rule receive timeout: %w", err)
	}

	return socket, nil
}

func runRuleMonitor(
	ctx context.Context,
	log *slog.Logger,
	handle func(netstate.RuleEvent),
	socket *nl.NetlinkSocket,
) {
	backoff := ruleMonitorInitialBackoff
	defer func() {
		if socket != nil {
			socket.Close()
		}
	}()

	for ctx.Err() == nil {
		messages, sender, err := socket.Receive()
		if errors.Is(err, unix.EAGAIN) {
			continue
		}

		if err != nil {
			log.WarnContext(ctx, "policy-rule subscription failed", "err", err)
			socket.Close()

			for ctx.Err() == nil {
				if !sleepMonitorRetry(ctx, backoff) {
					return
				}

				socket, err = subscribeRuleSocket(log)
				if err == nil {
					backoff = ruleMonitorInitialBackoff
					var event netstate.RuleEvent
					event.Resync = true
					handle(event)

					break
				}

				log.WarnContext(ctx, "policy-rule resubscribe failed", "err", err)
				backoff = min(backoff*ruleMonitorBackoffMultiplier, ruleMonitorMaxBackoff)
			}

			continue
		}

		if sender.Pid != 0 {
			continue
		}

		for _, message := range messages {
			event, err := UnmarshalRuleDeletion(log, message)
			if err != nil {
				log.WarnContext(ctx, "policy-rule event unreadable", "err", err)

				continue
			}

			if event.Family != "" {
				handle(event)
			}
		}
	}
}

// UnmarshalRuleDeletion decodes one Linux RTM_DELRULE netlink message into
// a RuleEvent for the policy-rule monitor loop.
//
// Messages of other types or unsupported address families return a zero
// RuleEvent with a nil error. Truncated headers or malformed attributes log
// a warning and return a wrapped static error.
//
// Example:
//
//	Input:  RTM_DELRULE for IPv4 priority 100 fwmark 0x1 lookup 101
//	Output: RuleEvent with Family "inet", Priority 100, Mark 1, TableID 101.
func UnmarshalRuleDeletion(
	log *slog.Logger,
	message syscall.NetlinkMessage,
) (netstate.RuleEvent, error) {
	var empty netstate.RuleEvent
	if message.Header.Type != unix.RTM_DELRULE {
		return empty, nil
	}

	if len(message.Data) < unix.SizeofRtMsg {
		log.Warn("short policy-rule header", "bytes", len(message.Data), "err", errShortRuleHeader)

		return empty, fmt.Errorf("%w: %d bytes", errShortRuleHeader, len(message.Data))
	}

	family := tunnelEndpointRouteFamily
	switch message.Data[0] {
	case unix.AF_INET:
	case unix.AF_INET6:
		family = string(httpFamilyV6)
	default:
		return empty, nil
	}

	event := netstate.RuleEvent{
		Resync:   false,
		Family:   family,
		TableID:  int(message.Data[4]),
		Priority: 0,
		From:     "",
		Mark:     0,
		IifName:  "",
		UIDRange: "",
		Protocol: 0,
	}
	attributes, err := nl.ParseRouteAttr(message.Data[unix.SizeofRtMsg:])
	if err != nil {
		log.Warn("policy-rule attributes unreadable", "err", err)

		return empty, fmt.Errorf("parse policy-rule attributes: %w", err)
	}

	for _, attribute := range attributes {
		if err := applyRuleDeletionAttr(
			log,
			family,
			message.Data[2],
			&event,
			attribute,
		); err != nil {
			return empty, err
		}
	}

	return event, nil
}

func applyRuleDeletionAttr(
	log *slog.Logger,
	family string,
	srcBits byte,
	event *netstate.RuleEvent,
	attribute syscall.NetlinkRouteAttr,
) error {
	var err error

	switch attribute.Attr.Type {
	case unix.FRA_PRIORITY:
		event.Priority, err = ruleAttributeInt(attribute.Value)
	case unix.FRA_TABLE:
		event.TableID, err = ruleAttributeInt(attribute.Value)
	case unix.FRA_FWMARK:
		if len(attribute.Value) != ruleAttrUint32Bytes {
			log.Warn(
				"invalid fwmark length",
				"bytes",
				len(attribute.Value),
				"err",
				errInvalidFwmarkLength,
			)

			return fmt.Errorf("%w: %d bytes", errInvalidFwmarkLength, len(attribute.Value))
		}

		event.Mark = binary.NativeEndian.Uint32(attribute.Value)
	case unix.FRA_IIFNAME:
		event.IifName = strings.TrimRight(string(attribute.Value), "\x00")
	case unix.FRA_PROTOCOL:
		if len(attribute.Value) != ruleAttrUint8Bytes {
			log.Warn(
				"invalid protocol length",
				"bytes",
				len(attribute.Value),
				"err",
				errInvalidProtocolLength,
			)

			return fmt.Errorf("%w: %d bytes", errInvalidProtocolLength, len(attribute.Value))
		}

		event.Protocol = attribute.Value[0]
	case unix.FRA_SRC:
		event.From, err = ruleSource(family, srcBits, attribute.Value)
	case unix.FRA_UID_RANGE:
		if len(attribute.Value) != ruleAttrUIDRangeBytes {
			log.Warn(
				"invalid uid range length",
				"bytes",
				len(attribute.Value),
				"err",
				errInvalidUIDRangeLength,
			)

			return fmt.Errorf("%w: %d bytes", errInvalidUIDRangeLength, len(attribute.Value))
		}

		start := binary.NativeEndian.Uint32(attribute.Value[:ruleAttrUint32Bytes])
		end := binary.NativeEndian.Uint32(attribute.Value[ruleAttrUint32Bytes:])
		event.UIDRange = strconv.FormatUint(uint64(start), 10) + "-" + strconv.FormatUint(
			uint64(end),
			10,
		)
	}

	return err
}

func ruleAttributeInt(value []byte) (int, error) {
	if len(value) != ruleAttrUint32Bytes {
		slog.Warn(
			"invalid numeric policy-rule attribute",
			"bytes",
			len(value),
			"err",
			errInvalidNumericAttrLen,
		)

		return 0, fmt.Errorf("%w: %d bytes", errInvalidNumericAttrLen, len(value))
	}

	return int(binary.NativeEndian.Uint32(value)), nil
}

func ruleSource(family string, bits byte, value []byte) (string, error) {
	address, ok := netip.AddrFromSlice(value)
	if !ok ||
		(family == tunnelEndpointRouteFamily && !address.Is4()) ||
		(family == string(httpFamilyV6) && !address.Is6()) {
		slog.Warn("invalid policy-rule source", "family", family, "err", errInvalidRuleSource)

		return "", fmt.Errorf("%w: %s", errInvalidRuleSource, family)
	}

	prefix := netip.PrefixFrom(address, int(bits))
	if !prefix.IsValid() {
		slog.Warn(
			"invalid policy-rule source length",
			"bits",
			bits,
			"err",
			errInvalidRuleSourceLength,
		)

		return "", fmt.Errorf("%w: %d", errInvalidRuleSourceLength, bits)
	}

	if int(bits) == address.BitLen() {
		return address.String(), nil
	}

	return prefix.Masked().String(), nil
}
