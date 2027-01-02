package dhcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"time"
)

func (client *Client6) acquire(
	ctx context.Context,
	transport DHCPv6Transport,
	config DHCPv6PDConfig,
	link LinkInfo,
	solicitMaxRT *time.Duration,
	previous *DHCPv6PDLease,
	end time.Time,
	solicitCount int,
	wake <-chan struct{},
) (DHCPv6PDLease, error) {
	solicit := dhcpv6Retransmission{
		maxDelay: dhcpv6SolicitMaxDelay,
		initial:  dhcpv6SolicitTimeout,
		maximum:  *solicitMaxRT,
		count:    solicitCount,
		duration: 0,
		end:      end,
	}
	var service *dhcpv6ExchangeService
	if wake != nil {
		service = &dhcpv6ExchangeService{
			next:     nil,
			expire:   nil,
			declines: nil,
			decline:  nil,
			wake:     wake,
		}
	}

	baseMatch := MatchDHCPv6Response(config, DHCPv6MessageAdvertise, nil)
	selector := NewAdvertiseSelector(func(candidate DHCPv6Message) bool {
		if !baseMatch(candidate) {
			return false
		}

		_, err := ParseDHCPv6Reply(candidate, config, nil, link, previous, client.clk.Now())

		return err == nil
	})
	advertise, err := client.exchangeWithSelector(
		ctx,
		transport,
		config,
		DHCPv6MessageSolicit,
		solicit,
		nil,
		previous,
		solicitMaxRT,
		service,
		selector,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	if _, err := ParseDHCPv6Reply(
		advertise,
		config,
		nil,
		link,
		previous,
		client.clk.Now(),
	); err != nil {
		return DHCPv6PDLease{}, err
	}

	if len(advertise.ServerID) == 0 {
		return DHCPv6PDLease{}, errDHCPv6AdvertiseNoServerID
	}

	return client.requestFromServer(
		ctx,
		transport,
		config,
		advertise.ServerID,
		link,
		solicitMaxRT,
		previous,
		previous,
		end,
	)
}

func (client *Client6) renew(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	rebinding bool,
	rebindAt time.Time,
	service *dhcpv6ExchangeService,
) (DHCPv6PDLease, error) {
	messageType := DHCPv6MessageRenew
	serverID := bytes.Clone(state.lease.ServerID)
	validUntil := LatestDHCPv6Validity(state.lease)
	timing := dhcpv6Retransmission{
		maxDelay: 0,
		initial:  dhcpv6RenewTimeout,
		maximum:  dhcpv6RenewMaxRT,
		count:    0,
		duration: 0,
		end:      earliestDHCPv6Time(validUntil, rebindAt),
	}
	if rebinding {
		messageType = DHCPv6MessageRebind
		serverID = nil
		timing.initial = dhcpv6RebindTimeout
		timing.maximum = dhcpv6RebindMaxRT
		timing.end = validUntil
	}

	reply, err := client.exchangeWithSelector(
		ctx,
		state.transport,
		client.cfg,
		messageType,
		timing,
		serverID,
		&state.lease,
		&state.solicitMaxRT,
		service,
		nil,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	return ParseDHCPv6Reply(reply, client.cfg, serverID, state.link, &state.lease, client.clk.Now())
}

func (client *Client6) requestFromServer(
	ctx context.Context,
	transport DHCPv6Transport,
	config DHCPv6PDConfig,
	serverID []byte,
	link LinkInfo,
	solicitMaxRT *time.Duration,
	requestPrevious *DHCPv6PDLease,
	parsePrevious *DHCPv6PDLease,
	end time.Time,
) (DHCPv6PDLease, error) {
	timing := dhcpv6Retransmission{
		maxDelay: 0,
		initial:  dhcpv6RequestTimeout,
		maximum:  dhcpv6RequestMaxRT,
		count:    dhcpv6RequestMaxCount,
		duration: 0,
		end:      end,
	}
	reply, err := client.exchangeWithSelector(
		ctx,
		transport,
		config,
		DHCPv6MessageRequest,
		timing,
		serverID,
		requestPrevious,
		solicitMaxRT,
		nil,
		nil,
	)
	if err != nil {
		return DHCPv6PDLease{}, err
	}

	return ParseDHCPv6Reply(reply, config, serverID, link, parsePrevious, client.clk.Now())
}

func (client *Client6) exchangeWithSelector(
	ctx context.Context,
	transport DHCPv6Transport,
	config DHCPv6PDConfig,
	messageType DHCPv6MessageType,
	timing dhcpv6Retransmission,
	serverID []byte,
	previous *DHCPv6PDLease,
	solicitMaxRT *time.Duration,
	service *dhcpv6ExchangeService,
	selector *AdvertiseSelector,
) (DHCPv6Message, error) {
	prepare := func(message *DHCPv6Message) error {
		if len(serverID) != 0 {
			message.ServerID = bytes.Clone(serverID)
		}

		client.configureMessage(message, config, messageType, previous)

		return nil
	}
	expected := DHCPv6MessageReply
	if messageType == DHCPv6MessageSolicit {
		expected = DHCPv6MessageAdvertise
	}

	match := MatchDHCPv6Response(config, expected, serverID)
	if selector != nil {
		match = selector.Match
	}

	response, err := client.exchangeRetransmitting(
		ctx,
		transport,
		config,
		messageType,
		timing,
		prepare,
		match,
		service,
		selector,
	)
	if err != nil {
		client.log.WarnContext(ctx, "dhcpv6: exchange failed", "message", messageType, "err", err)

		return DHCPv6Message{}, fmt.Errorf("exchange DHCPv6 %s: %w", messageType, err)
	}

	UpdateDHCPv6SolMaxRT(response, solicitMaxRT)

	return response, nil
}

func (client *Client6) exchangeRetransmitting(
	ctx context.Context,
	transport DHCPv6Transport,
	config DHCPv6PDConfig,
	messageType DHCPv6MessageType,
	timing dhcpv6Retransmission,
	prepare func(*DHCPv6Message) error,
	match func(DHCPv6Message) bool,
	service *dhcpv6ExchangeService,
	selector *AdvertiseSelector,
) (DHCPv6Message, error) {
	transactionID, err := client.nextTransactionID()
	if err != nil {
		client.log.WarnContext(ctx, "dhcpv6: transaction ID unavailable", "err", err)

		return DHCPv6Message{}, fmt.Errorf("create DHCPv6 %s transaction ID: %w", messageType, err)
	}

	if err := client.waitInitialDelay(ctx, timing.maxDelay); err != nil {
		return DHCPv6Message{}, err
	}

	started := client.clk.Now()
	end := timing.end
	if timing.duration > 0 {
		end = earliestDHCPv6Time(end, started.Add(timing.duration))
	}

	retransmitWait := FirstDHCPv6RT(messageType, timing.initial)

	for transmission := 0; timing.count == 0 || transmission < timing.count; {
		sent := client.clk.Now()
		if !end.IsZero() && !sent.Before(end) {
			break
		}

		transmission++
		if selector != nil && transmission > 1 {
			selector.EnableImmediate()
		}

		var message DHCPv6Message
		message.MessageType = messageType
		message.TransactionID = transactionID
		message.ClientID = bytes.Clone(config.DUID)
		if err := prepare(&message); err != nil {
			return DHCPv6Message{}, err
		}

		message.ElapsedTime = min(sent.Sub(started), dhcpv6MaxElapsedTime)
		response, err := client.transmit(
			ctx,
			transport,
			message,
			match,
			earliestDHCPv6Time(end, sent.Add(retransmitWait)),
			service,
		)
		if err == nil {
			return response, nil
		}

		if !errors.Is(err, errDHCPv6ExchangeTimeout) {
			return DHCPv6Message{}, err
		}

		if selector != nil {
			if best, ok := selector.TakeBest(); ok {
				return best, nil
			}
		}

		retransmitWait = NextDHCPv6RT(retransmitWait, timing.maximum)
	}

	return DHCPv6Message{}, errDHCPv6ExchangeTimeout
}

func (client *Client6) transmit(
	ctx context.Context,
	transport DHCPv6Transport,
	message DHCPv6Message,
	match func(DHCPv6Message) bool,
	until time.Time,
	service *dhcpv6ExchangeService,
) (DHCPv6Message, error) {
	attemptCtx, cancel := context.WithDeadline(ctx, until)
	defer cancel()

	results := client.startSend(ctx, attemptCtx, transport, message, match)
	abandoned := false
	woken := false

	for {
		stopDue, due, declines, wake := client.serviceChannels(service, abandoned)
		var listening <-chan struct{}
		if results == nil {
			listening = attemptCtx.Done()
		}

		select {
		case result := <-results:
			results = nil
			stopDue()
			if abandoned {
				return DHCPv6Message{}, endedTransmission(ctx, abandoned, woken)
			}

			if result.err == nil {
				return result.response, nil
			}

			if attemptCtx.Err() != nil {
				return DHCPv6Message{}, endedTransmission(ctx, abandoned, woken)
			}

			client.log.WarnContext(
				ctx,
				"dhcpv6: transmission failed",
				"message",
				message.MessageType,
				"err",
				result.err,
			)
		case <-listening:
			stopDue()

			return DHCPv6Message{}, endedTransmission(ctx, abandoned, woken)
		case <-due:
			stopDue()
			if !service.expire(ctx) {
				abandoned = true
				cancel()
			}
		case address := <-declines:
			stopDue()
			if !service.decline(ctx, address) {
				abandoned = true
				cancel()
			}
		case <-wake:
			stopDue()
			abandoned, woken = true, true
			cancel()
		}
	}
}

func (client *Client6) startSend(
	ctx context.Context,
	attemptCtx context.Context,
	transport DHCPv6Transport,
	message DHCPv6Message,
	match func(DHCPv6Message) bool,
) chan dhcpv6TransmissionResult {
	results := make(chan dhcpv6TransmissionResult, 1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				client.log.ErrorContext(ctx, "dhcpv6: receive panicked", "err", recovered)
				var empty DHCPv6Message
				results <- dhcpv6TransmissionResult{
					response: empty,
					err:      fmt.Errorf("%w: %v", errDHCPv6ReceivePanic, recovered),
				}
			}
		}()

		response, err := transport.SendAndRead(attemptCtx, message, match)
		results <- dhcpv6TransmissionResult{response: response, err: err}
	}()

	return results
}

func (client *Client6) configureMessage(
	message *DHCPv6Message,
	config DHCPv6PDConfig,
	messageType DHCPv6MessageType,
	previous *DHCPv6PDLease,
) {
	message.MessageType = messageType
	message.UseDNS = config.UseDNS
	now := client.clk.Now()

	if config.RequestPrefix && messageType != DHCPv6MessageDecline {
		var option DHCPv6IAPDOption
		option.IAID = config.IAID
		if previous != nil {
			for _, prefix := range previous.Prefixes {
				if now.Before(prefix.ValidUntil) {
					var prefixOpt DHCPv6PrefixOption
					prefixOpt.Prefix = prefix.Prefix
					option.Prefixes = append(option.Prefixes, prefixOpt)
				}
			}
		} else if config.Hint.IsValid() {
			var prefixOpt DHCPv6PrefixOption
			prefixOpt.Prefix = config.Hint
			option.Prefixes = append(option.Prefixes, prefixOpt)
		}

		message.IAPD = []DHCPv6IAPDOption{option}
	}

	if config.RequestAddress {
		var option DHCPv6IANAOption
		option.IAID = config.IANAIAID
		if previous != nil {
			for _, address := range previous.Addresses {
				if messageType == DHCPv6MessageDecline || now.Before(address.ValidUntil) {
					var addrOpt DHCPv6AddressOption
					addrOpt.Address = address.Address
					option.Addresses = append(option.Addresses, addrOpt)
				}
			}
		}

		message.IANA = []DHCPv6IANAOption{option}
	}
}

func (client *Client6) renewalService(state *dhcpv6NegotiationState) *dhcpv6ExchangeService {
	return &dhcpv6ExchangeService{
		next: func() time.Time {
			return NextDHCPv6Deadline(state.lease, state.notifiedThrough)
		},
		expire: func(context.Context) bool {
			now := client.clk.Now()
			deadline := NextDHCPv6Deadline(state.lease, state.notifiedThrough)
			if deadline.IsZero() || now.Before(deadline) {
				return true
			}

			state.lease = ExpireDHCPv6Assignments(state.lease, now)
			client.Publish(state.lease)
			state.notifiedThrough = deadline

			return len(state.lease.Prefixes) != 0 || len(state.lease.Addresses) != 0
		},
		declines: client.declines,
		decline: func(ctx context.Context, address netip.Addr) bool {
			assigned := len(state.lease.Addresses)
			client.processDecline(ctx, state, address)

			return len(state.lease.Addresses) == assigned
		},
		wake: nil,
	}
}

func (client *Client6) processDecline(
	ctx context.Context,
	state *dhcpv6NegotiationState,
	address netip.Addr,
) {
	if !address.IsValid() {
		return
	}

	addresses := make([]DelegatedAddress, 0, len(state.lease.Addresses))
	found := false

	for _, assigned := range state.lease.Addresses {
		if assigned.Address == address {
			found = true

			continue
		}

		addresses = append(addresses, assigned)
	}

	if !found {
		return
	}

	state.lease.Addresses = addresses
	if len(state.lease.Prefixes)+len(addresses) == 0 {
		state.lease.DNS = nil
	}

	client.Publish(state.lease)
	state.reacquireAddress = true
	declined := state.lease
	declined.Addresses = []DelegatedAddress{
		{
			Address:        address,
			PreferredUntil: time.Time{},
			ValidUntil:     time.Time{},
		},
	}
	timing := dhcpv6Retransmission{
		maxDelay: 0,
		initial:  dhcpv6DeclineTimeout,
		maximum:  0,
		count:    1,
		duration: 0,
		end:      time.Time{},
	}
	if _, err := client.exchangeWithSelector(
		ctx,
		state.transport,
		client.cfg,
		DHCPv6MessageDecline,
		timing,
		state.lease.ServerID,
		&declined,
		&state.solicitMaxRT,
		nil,
		nil,
	); err != nil {
		client.log.WarnContext(ctx, "dhcpv6: decline failed", "address", address, "err", err)
	}
}

func (client *Client6) updateRAWake(
	ctx context.Context,
	lease DHCPv6PDLease,
	current *dhcpv6RAWake,
) *dhcpv6RAWake {
	if len(lease.Prefixes) != 0 || len(lease.Addresses) != 0 || client.openRA == nil {
		current.stop()

		return nil
	}

	if current != nil {
		return current
	}

	watchCtx, cancel := context.WithCancel(ctx)
	watch := &dhcpv6RAWake{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(watch.done)
		defer func() {
			if recovered := recover(); recovered != nil {
				client.log.ErrorContext(
					watchCtx,
					"dhcpv6: RA wake watcher panicked",
					"err",
					recovered,
				)
			}
		}()

		client.runRAWakeWatcher(watchCtx)
	}()

	return watch
}

func (client *Client6) runRAWakeWatcher(ctx context.Context) {
	socket, openErr := OpenWithLinkLocalRetry(
		ctx,
		client.log,
		client.cfg.Iface,
		client.openRA,
		func(waitCtx context.Context, _ *slog.Logger, _ string, _ int) error {
			if !client.waitDuration(waitCtx, time.Second) {
				return waitCtx.Err()
			}

			return nil
		},
	)
	if openErr != nil {
		return
	}

	defer func() { _ = socket.Close() }()

	var lastConfigured time.Time

	for ctx.Err() == nil {
		advertisement, err := socket.ReceiveRA(ctx, dhcpv6RAWakeRead, false)
		if errors.Is(err, context.DeadlineExceeded) {
			continue
		}

		if err != nil {
			if ctx.Err() == nil {
				client.log.WarnContext(ctx, "dhcpv6: RA wake watcher read failed", "err", err)
			}

			return
		}

		if advertisement.ManagedConfiguration || advertisement.OtherConfiguration {
			now := client.clk.Now()
			if ShouldWakeAfterQuiet(now, lastConfigured) {
				client.Wake()
			}

			lastConfigured = now
		}
	}
}

func (watch *dhcpv6RAWake) stop() {
	if watch == nil {
		return
	}

	watch.cancel()
	<-watch.done
}

func (client *Client6) solicitWake(lease DHCPv6PDLease) <-chan struct{} {
	if len(lease.Prefixes) != 0 || len(lease.Addresses) != 0 {
		return nil
	}

	select {
	case <-client.wake:
	default:
	}

	return client.wake
}

func (client *Client6) waitOneSecond(ctx context.Context) bool {
	return client.waitDuration(ctx, time.Second)
}

func (client *Client6) waitDuration(ctx context.Context, duration time.Duration) bool {
	if duration <= 0 {
		return ctx.Err() == nil
	}

	timer := client.clk.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C():
		return true
	}
}

func (client *Client6) waitInitialDelay(ctx context.Context, maxDelay time.Duration) error {
	if maxDelay <= 0 {
		return nil
	}

	delay, err := rand.Int(rand.Reader, big.NewInt(int64(maxDelay)))
	if err != nil {
		client.log.WarnContext(ctx, "dhcpv6: initial delay unavailable", "err", err)

		return fmt.Errorf("choose DHCPv6 initial delay: %w", err)
	}

	if !client.waitDuration(ctx, time.Duration(delay.Int64())) {
		return errDHCPv6ExchangeInterrupted
	}

	return nil
}

func (client *Client6) waitOrDecline(
	ctx context.Context,
	duration time.Duration,
	wake <-chan struct{},
) (netip.Addr, bool, bool) {
	if duration < 0 {
		duration = 0
	}

	timer := client.clk.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return netip.Addr{}, false, false
	case <-timer.C():
		return netip.Addr{}, true, false
	case address := <-client.declines:
		return address, true, false
	case <-wake:
		return netip.Addr{}, true, true
	}
}

func (client *Client6) serviceChannels(
	service *dhcpv6ExchangeService,
	abandoned bool,
) (func(), <-chan time.Time, <-chan netip.Addr, <-chan struct{}) {
	stopNoop := func() {}
	if service == nil || abandoned {
		return stopNoop, nil, nil, nil
	}

	stopFn := stopNoop
	var due <-chan time.Time
	if service.next != nil {
		if next := service.next(); !next.IsZero() {
			timer := client.clk.NewTimer(max(next.Sub(client.clk.Now()), 0))
			stopFn = func() { timer.Stop() }
			due = timer.C()
		}
	}

	return stopFn, due, service.declines, service.wake
}

func (client *Client6) nextTransactionID() ([3]byte, error) {
	if client.generateXID != nil {
		return client.generateXID()
	}

	var xid [3]byte
	if _, err := rand.Read(xid[:]); err != nil {
		client.log.Warn("dhcpv6: random transaction ID failed", "err", err)

		return xid, fmt.Errorf("read DHCPv6 transaction ID: %w", err)
	}

	return xid, nil
}

func endedTransmission(ctx context.Context, abandoned, woken bool) error {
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

func earliestDHCPv6Time(current, candidate time.Time) time.Time {
	if current.IsZero() || candidate.Before(current) {
		return candidate
	}

	return current
}

func dhcpv6WaitDuration(wait time.Duration, now, deadline time.Time) time.Duration {
	if !deadline.IsZero() {
		wait = min(wait, deadline.Sub(now))
	}

	return wait
}
