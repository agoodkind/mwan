package resolver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mdlayher/ndp"
	"goodkind.io/mwan/daemon/internal/netif"
)

var errRAObserverPanic = errors.New("resolver RA observer panicked")

type raClient interface {
	ReceiveRA(
		ctx context.Context,
		timeout time.Duration,
		solicit bool,
	) (*ndp.RouterAdvertisement, netip.Addr, error)
	Close() error
}

type raSession struct {
	mu         sync.Mutex
	name       string
	index      int
	cancel     context.CancelFunc
	done       chan struct{}
	servers    map[netip.Addr]map[netip.Addr]time.Time
	failure    error
	openClient func(string, *slog.Logger) (raClient, error)
	waitReady  func(context.Context, *slog.Logger, string) error
}

func (module *Module) routerDNS(
	ctx context.Context,
	connID string,
	link netif.OwnedLinkResult,
	log *slog.Logger,
) ([]netip.Addr, error) {
	session := module.ra[connID]
	start := session == nil
	var failure error
	if session != nil {
		select {
		case <-session.done:
			session.mu.Lock()
			failure = session.failure
			session.failure = nil
			session.mu.Unlock()
			session.cancel()
			start = true
		default:
		}
	}

	if session != nil && (session.index != link.IfIndex || session.name != link.ActualName) {
		session.cancel()
		session = nil
		start = true
	}

	if session == nil {
		session = &raSession{
			mu:         sync.Mutex{},
			name:       link.ActualName,
			index:      link.IfIndex,
			cancel:     nil,
			done:       nil,
			servers:    map[netip.Addr]map[netip.Addr]time.Time{},
			failure:    nil,
			openClient: nil,
			waitReady:  nil,
		}
		module.ra[connID] = session
	}

	if start {
		ctx, cancel := context.WithCancel(ctx)
		session.cancel = cancel
		session.done = make(chan struct{})
		done := session.done
		go func() {
			var observationErr error
			defer func() {
				panicked := false
				if recovered := recover(); recovered != nil {
					observationErr = fmt.Errorf(
						"%w on %s: %v",
						errRAObserverPanic,
						session.name,
						recovered,
					)
					panicked = true
				}

				session.mu.Lock()
				session.failure = observationErr
				session.mu.Unlock()
				close(done)
				if panicked && module.Env.RequestReconcile != nil {
					module.Env.RequestReconcile("resolver RA observer failed")
				}
			}()
			observationErr = session.observe(ctx, log, module.Env.RequestReconcile)
		}()
	}

	return session.current(time.Now()), failure
}

func (session *raSession) current(now time.Time) []netip.Addr {
	session.mu.Lock()
	defer session.mu.Unlock()

	servers := []netip.Addr{}
	for _, router := range session.servers {
		for server, until := range router {
			if now.Before(until) && !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}

	slices.SortFunc(servers, netip.Addr.Compare)

	return servers
}

func (session *raSession) observe(
	ctx context.Context,
	log *slog.Logger,
	request func(string),
) error {
	openClient := session.openClient
	if openClient == nil {
		openClient = func(iface string, logger *slog.Logger) (raClient, error) {
			return netif.NewRAClient(iface, logger)
		}
	}

	client, err := netif.OpenWithLinkLocalRetry(
		ctx,
		log,
		session.name,
		openClient,
		session.waitReady,
	)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}

		log.WarnContext(
			ctx,
			"resolver RA observer startup failed",
			"operation",
			"open",
			"result",
			"failed",
		)

		return fmt.Errorf("open resolver RA observer on %s: %w", session.name, err)
	}
	defer client.Close()
	previous := session.current(time.Now())
	solicit := true

	for ctx.Err() == nil {
		advertisement, router, err := client.ReceiveRA(ctx, time.Second, solicit)
		solicit = false
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				return nil
			}

			log.WarnContext(
				ctx,
				"resolver RA observation failed",
				"operation",
				"receive",
				"result",
				"failed",
			)

			return fmt.Errorf("receive resolver RA on %s: %w", session.name, err)
		}

		if err == nil {
			session.update(router, advertisement, time.Now())
		}

		current := session.current(time.Now())
		if !slices.Equal(previous, current) && request != nil {
			request("router advertisement DNS changed")
		}

		previous = current
	}

	return nil
}

func (session *raSession) update(
	router netip.Addr,
	advertisement *ndp.RouterAdvertisement,
	now time.Time,
) {
	session.mu.Lock()
	defer session.mu.Unlock()
	servers := session.servers[router]
	if servers == nil {
		servers = map[netip.Addr]time.Time{}
		session.servers[router] = servers
	}

	for _, option := range advertisement.Options {
		value, ok := option.(*ndp.RecursiveDNSServer)
		if !ok {
			continue
		}

		for _, server := range value.Servers {
			if !server.Is6() || server.IsUnspecified() || server.IsMulticast() {
				continue
			}

			if value.Lifetime == 0 {
				delete(servers, server)
			} else {
				servers[server] = now.Add(value.Lifetime)
			}
		}
	}

	for source, values := range session.servers {
		for server, until := range values {
			if !now.Before(until) {
				delete(values, server)
			}
		}

		if len(values) == 0 {
			delete(session.servers, source)
		}
	}
}
