package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

var errDHCPv6ReceivePanic = errors.New("DHCPv6 receive panicked")

type dhcpv6TransmissionResult struct {
	response *dhcpv6.Message
	err      error
}

// transmitDHCPv6 sends one transmission and listens until the next one is due.
// nclient6 matches a reply only during SendAndRead. SendAndRead runs in its own
// goroutine, and this goroutine runs the service work.
func transmitDHCPv6(
	ctx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	message *dhcpv6.Message,
	match nclient6.Matcher,
	until time.Time,
	service *dhcpv6ExchangeService,
) (*dhcpv6.Message, error) {
	if message.MessageType == dhcpv6.MessageTypeSolicit {
		log.InfoContext(
			ctx,
			"dhcpv6: Client schedules wait until next Solicit retransmission or exchange end",
			"iface",
			config.Iface,
			"xid",
			message.TransactionID,
			"wait",
			until.Sub(config.Clock.Now()),
		)
	}

	attemptCtx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	results := startDHCPv6Send(ctx, attemptCtx, log, transport, config, message, match)
	abandoned := false
	woken := false

	for {
		dueTimer, due, declines, wake := dhcpv6ServiceChannels(service, abandoned, config)

		// Any SendAndRead error, from the send or the receive, counts as the transmission.
		// The wait ends at until, the next retransmission time or the end of the exchange.
		var listening <-chan struct{}
		if results == nil {
			listening = attemptCtx.Done()
		}

		select {
		case result := <-results:
			results = nil
			if abandoned {
				stopDHCPv6Timer(dueTimer)

				return nil, endedDHCPv6Transmission(ctx, abandoned, woken)
			}

			if result.err == nil {
				stopDHCPv6Timer(dueTimer)

				return result.response, nil
			}

			if attemptCtx.Err() != nil {
				stopDHCPv6Timer(dueTimer)

				return nil, endedDHCPv6Transmission(ctx, abandoned, woken)
			}

			log.WarnContext(
				ctx,
				"dhcpv6: transmission failed",
				"iface",
				config.Iface,
				"message",
				message.MessageType,
				"xid",
				message.TransactionID,
				"err",
				result.err,
			)
		case <-listening:
			stopDHCPv6Timer(dueTimer)

			return nil, endedDHCPv6Transmission(ctx, abandoned, woken)
		case <-due:
			if !service.expire(ctx) {
				abandoned = true
				cancel()
			}
		case address := <-declines:
			if !service.decline(ctx, address) {
				abandoned = true
				cancel()
			}
		case <-wake:
			abandoned, woken = true, true
			cancel()
		}

		stopDHCPv6Timer(dueTimer)
	}
}

func dhcpv6ServiceChannels(
	service *dhcpv6ExchangeService,
	abandoned bool,
	config DHCPv6PDConfig,
) (*time.Timer, <-chan time.Time, <-chan netip.Addr, <-chan struct{}) {
	if service == nil || abandoned {
		return nil, nil, nil, nil
	}

	dueTimer := service.dueTimer(config)
	var due <-chan time.Time
	if dueTimer != nil {
		due = dueTimer.C
	}

	return dueTimer, due, service.declines, service.wake
}

func startDHCPv6Send(
	ctx context.Context,
	attemptCtx context.Context,
	log *slog.Logger,
	transport *nclient6.Client,
	config DHCPv6PDConfig,
	message *dhcpv6.Message,
	match nclient6.Matcher,
) chan dhcpv6TransmissionResult {
	results := make(chan dhcpv6TransmissionResult, 1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"dhcpv6: receive panicked",
					"iface",
					config.Iface,
					"xid",
					message.TransactionID,
					"err",
					recovered,
				)
				results <- dhcpv6TransmissionResult{
					response: nil,
					err:      fmt.Errorf("%w: %v", errDHCPv6ReceivePanic, recovered),
				}
			}
		}()
		response, err := transport.SendAndRead(attemptCtx, transport.RemoteAddr(), message, match)
		results <- dhcpv6TransmissionResult{response: response, err: err}
	}()

	return results
}

func (service *dhcpv6ExchangeService) dueTimer(config DHCPv6PDConfig) *time.Timer {
	if service.next == nil {
		return nil
	}

	next := service.next()
	if next.IsZero() {
		return nil
	}

	return time.NewTimer(max(next.Sub(config.Clock.Now()), 0))
}

func endedDHCPv6Transmission(ctx context.Context, abandoned, woken bool) error {
	if ctx.Err() != nil {
		return errDHCPv6ExchangeInterrupted
	}

	if woken {
		return errDHCPv6ExchangeWoken
	}

	if abandoned {
		return errDHCPv6ExchangeAbandoned
	}

	return errDHCPv6ExchangeTimeout
}

func stopDHCPv6Timer(timer *time.Timer) {
	if timer != nil {
		timer.Stop()
	}
}
