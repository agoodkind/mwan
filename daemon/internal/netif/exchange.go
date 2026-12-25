package netif

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

// RFC 8415 section 7.6 transmission and retransmission parameters.
const (
	dhcpv6SolicitMaxDelay    = time.Second
	dhcpv6SolicitTimeout     = time.Second
	dhcpv6RequestTimeout     = time.Second
	dhcpv6RequestMaxRT       = 30 * time.Second
	dhcpv6RequestMaxCount    = 10
	dhcpv6ConfirmMaxDelay    = time.Second
	dhcpv6ConfirmTimeout     = time.Second
	dhcpv6ConfirmMaxRT       = 4 * time.Second
	dhcpv6ConfirmMaxDuration = 10 * time.Second
	dhcpv6RenewTimeout       = 10 * time.Second
	dhcpv6RenewMaxRT         = 600 * time.Second
	dhcpv6RebindTimeout      = 10 * time.Second
	dhcpv6RebindMaxRT        = 600 * time.Second
	dhcpv6DeclineTimeout     = time.Second
	// RFC 8415 section 21.9 caps Elapsed Time at 0xffff hundredths of a second.
	dhcpv6MaxElapsedTime = 0xffff * 10 * time.Millisecond
	// nclient6 ends a send at its own timeout. This limit exceeds the largest
	// SOL_MAX_RT a server may set, and each transmission context ends first.
	dhcpv6TransportTimeout = 48 * time.Hour
	dhcpv6JitterDivisor    = 10
)

var errDHCPv6ExchangeTimeout = errors.New("DHCPv6 exchange ended without a reply")

var errDHCPv6ExchangeInterrupted = errors.New("DHCPv6 exchange interrupted")

var errDHCPv6ExchangeAbandoned = errors.New("DHCPv6 exchange ended after a lease change")

var errDHCPv6ExchangeWoken = errors.New("DHCPv6 Solicit schedule restarted")

// dhcpv6Retransmission stores the RFC 8415 section 15 parameters of one
// exchange. A zero count, duration, or end leaves that limit unset.
type dhcpv6Retransmission struct {
	maxDelay time.Duration
	initial  time.Duration
	maximum  time.Duration
	count    int
	duration time.Duration
	end      time.Time
}

// dhcpv6ExchangeService runs lease work that must not wait for a long
// exchange to end. The expire and decline callbacks return false to end
// the exchange.
type dhcpv6ExchangeService struct {
	next     func() time.Time
	expire   func(ctx context.Context) bool
	declines <-chan netip.Addr
	decline  func(ctx context.Context, address netip.Addr) bool
	wake     <-chan struct{}
}

func dhcpv6TransportOptions() []nclient6.ClientOpt {
	return []nclient6.ClientOpt{nclient6.WithRetry(1), nclient6.WithTimeout(dhcpv6TransportTimeout)}
}

// exchangeDHCPv6Retransmitting uses one transaction ID for every
// transmission of the exchange. A late reply to an earlier transmission
// matches that ID and completes it.
func exchangeDHCPv6Retransmitting(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	messageType dhcpv6.MessageType,
	timing dhcpv6Retransmission,
	prepare func(*dhcpv6.Message) error,
	match nclient6.Matcher,
	service *dhcpv6ExchangeService,
) (*dhcpv6.Message, error) {
	return exchangeDHCPv6RetransmittingWithSelector(
		ctx,
		log,
		transport,
		config,
		messageType,
		timing,
		prepare,
		match,
		service,
		nil,
	)
}

func exchangeDHCPv6RetransmittingWithSelector(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	messageType dhcpv6.MessageType,
	timing dhcpv6Retransmission,
	prepare func(*dhcpv6.Message) error,
	match nclient6.Matcher,
	service *dhcpv6ExchangeService,
	selector *dhcpv6AdvertiseSelector,
) (*dhcpv6.Message, error) {
	duid, err := dhcpv6.DUIDFromBytes(config.DUID)
	if err != nil {
		log.WarnContext(ctx, "dhcpv6: invalid configured DUID", "iface", config.Iface, "err", err)

		return nil, fmt.Errorf("decode DHCPv6 DUID: %w", err)
	}

	transactionID, err := dhcpv6.GenerateTransactionID()
	if err != nil {
		log.WarnContext(
			ctx,
			"dhcpv6: transaction ID unavailable",
			"iface",
			config.Iface,
			"message",
			messageType,
			"err",
			err,
		)

		return nil, fmt.Errorf("create DHCPv6 %s transaction ID: %w", messageType, err)
	}

	if err := waitDHCPv6InitialDelay(ctx, log, config, messageType, timing.maxDelay); err != nil {
		return nil, err
	}

	started := time.Now()
	end := timing.end
	if timing.duration > 0 {
		end = earliestDHCPv6Time(end, started.Add(timing.duration))
	}

	response, sent, transmission, err := runDHCPv6RetransmitLoop(
		ctx,
		log,
		transport,
		config,
		duid,
		transactionID,
		messageType,
		timing,
		started,
		end,
		prepare,
		match,
		service,
		selector,
	)
	if err != nil {
		return nil, err
	}

	if response == nil {
		return nil, dhcpv6ExchangeTimeoutErr(
			ctx,
			log,
			config,
			messageType,
			transactionID,
			transmission,
			started,
		)
	}

	replied := time.Now()
	log.InfoContext(
		ctx,
		"dhcpv6: exchange completed",
		"iface",
		config.Iface,
		"message",
		messageType,
		"xid",
		transactionID,
		"transmissions",
		transmission,
		"reply_delay",
		replied.Sub(sent),
		"elapsed",
		replied.Sub(started),
	)

	return response, nil
}

func dhcpv6ExchangeTimeoutErr(
	ctx context.Context,
	log *slog.Logger,
	config DHCPv6PDConfig,
	messageType dhcpv6.MessageType,
	transactionID dhcpv6.TransactionID,
	transmission int,
	started time.Time,
) error {
	log.WarnContext(
		ctx,
		"dhcpv6: exchange ended without a reply",
		"iface",
		config.Iface,
		"message",
		messageType,
		"xid",
		transactionID,
		"transmissions",
		transmission,
		"elapsed",
		time.Since(started),
	)

	return fmt.Errorf("DHCPv6 %s xid %s: %w", messageType, transactionID, errDHCPv6ExchangeTimeout)
}

func waitDHCPv6InitialDelay(
	ctx context.Context,
	log *slog.Logger,
	config DHCPv6PDConfig,
	messageType dhcpv6.MessageType,
	maxDelay time.Duration,
) error {
	if maxDelay <= 0 {
		return nil
	}

	delay, err := rand.Int(rand.Reader, big.NewInt(int64(maxDelay)))
	if err != nil {
		log.WarnContext(
			ctx,
			"dhcpv6: initial delay unavailable",
			"iface",
			config.Iface,
			"message",
			messageType,
			"err",
			err,
		)

		return fmt.Errorf("choose DHCPv6 %s delay: %w", messageType, err)
	}

	if !waitDHCPv6Duration(ctx, time.Duration(delay.Int64())) {
		return errDHCPv6ExchangeInterrupted
	}

	return nil
}

func runDHCPv6RetransmitLoop(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	duid dhcpv6.DUID,
	transactionID dhcpv6.TransactionID,
	messageType dhcpv6.MessageType,
	timing dhcpv6Retransmission,
	started time.Time,
	end time.Time,
	prepare func(*dhcpv6.Message) error,
	match nclient6.Matcher,
	service *dhcpv6ExchangeService,
	selector *dhcpv6AdvertiseSelector,
) (*dhcpv6.Message, time.Time, int, error) {
	retransmitWait := firstDHCPv6RT(messageType, timing.initial)
	var response *dhcpv6.Message
	var sent time.Time
	var err error

	transmission := 0
	for response == nil && (timing.count == 0 || transmission < timing.count) {
		sent = time.Now()
		if !end.IsZero() && !sent.Before(end) {
			break
		}

		transmission++
		if selector != nil && transmission > 1 {
			selector.enableImmediate()
		}

		message := &dhcpv6.Message{
			MessageType:   messageType,
			TransactionID: transactionID,
			Options:       dhcpv6.MessageOptions{Options: dhcpv6.Options{}},
		}
		dhcpv6.WithClientID(duid)(message)
		if err := prepare(message); err != nil {
			return nil, sent, transmission, err
		}

		message.UpdateOption(dhcpv6.OptElapsedTime(min(sent.Sub(started), dhcpv6MaxElapsedTime)))
		if transmission > 1 {
			log.DebugContext(
				ctx,
				"dhcpv6: retransmitting",
				"iface",
				config.Iface,
				"message",
				messageType,
				"xid",
				transactionID,
				"transmission",
				transmission,
				"rt",
				retransmitWait,
				"elapsed",
				sent.Sub(started),
			)
		}

		response, err = transmitDHCPv6(
			ctx,
			log,
			transport,
			config,
			message,
			match,
			earliestDHCPv6Time(end, sent.Add(retransmitWait)),
			service,
		)
		if err != nil && !errors.Is(err, errDHCPv6ExchangeTimeout) {
			return nil, sent, transmission, err
		}

		if response == nil && selector != nil {
			if best := selector.takeBest(); best != nil {
				return best, sent, transmission, nil
			}
		}

		retransmitWait = nextDHCPv6RT(retransmitWait, timing.maximum)
	}

	return response, sent, transmission, nil
}

// RFC 8415 section 18.2.1 requires the first Solicit RT to be strictly
// greater than IRT, so RAND for that RT is positive instead of signed.
func firstDHCPv6RT(messageType dhcpv6.MessageType, initial time.Duration) time.Duration {
	if messageType != dhcpv6.MessageTypeSolicit {
		return jitterDHCPv6(initial)
	}

	extra, err := rand.Int(rand.Reader, big.NewInt(int64(initial/dhcpv6JitterDivisor)))
	if err != nil {
		return initial + initial/dhcpv6JitterDivisor
	}

	return initial + time.Duration(extra.Int64()) + 1
}

func nextDHCPv6RT(previous, maximum time.Duration) time.Duration {
	next := previous + jitterDHCPv6(previous)
	if maximum > 0 && next > maximum {
		return jitterDHCPv6(maximum)
	}

	return next
}

func earliestDHCPv6Time(current, candidate time.Time) time.Time {
	if current.IsZero() || candidate.Before(current) {
		return candidate
	}

	return current
}
