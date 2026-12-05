//go:build linux && protocol

package protocol_test

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type dhcpv6TimerMode int

const (
	dhcpv6TimerLateReply dhcpv6TimerMode = iota
	dhcpv6TimerSilentUntilExpiry

	dhcpv6TimerPrefix         = "2001:db8:30::/60"
	dhcpv6TimerAddress        = "2001:db8:30::1/128"
	dhcpv6TimerT1             = time.Second
	dhcpv6TimerT2             = 5 * time.Second
	dhcpv6TimerPreferred      = 6 * time.Second
	dhcpv6TimerValid          = 8 * time.Second
	dhcpv6TimerReplyDelay     = 3 * time.Second
	dhcpv6TimerWANTable       = 100
	dhcpv6TimerSolicitDelay   = time.Second
	dhcpv6TimerSolicitMaxRT   = 1100 * time.Millisecond
	dhcpv6TimerScheduleMargin = 500 * time.Millisecond
)

type dhcpv6TimerObservation struct {
	messageType         dhcpv6.MessageType
	transactionID       dhcpv6.TransactionID
	elapsed             time.Duration
	received            time.Time
	answered            bool
	replyWriteStarted   time.Time
	replyWriteCompleted time.Time
}

type dhcpv6TimerLog struct {
	mu      sync.Mutex
	entries []dhcpv6TimerObservation
	changed chan struct{}
	failed  chan error
}

func (log *dhcpv6TimerLog) add(observation dhcpv6TimerObservation) int {
	log.mu.Lock()
	log.entries = append(log.entries, observation)
	index := len(log.entries) - 1
	log.mu.Unlock()
	log.notify()
	return index
}

func (log *dhcpv6TimerLog) markReplied(index int, started, completed time.Time) {
	log.mu.Lock()
	log.entries[index].replyWriteStarted = started
	log.entries[index].replyWriteCompleted = completed
	log.entries[index].answered = true
	log.mu.Unlock()
	log.notify()
}

func (log *dhcpv6TimerLog) fail(err error) {
	select {
	case log.failed <- err:
	default:
	}
}

func (log *dhcpv6TimerLog) notify() {
	select {
	case log.changed <- struct{}{}:
	default:
	}
}

func (log *dhcpv6TimerLog) snapshot() []dhcpv6TimerObservation {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]dhcpv6TimerObservation(nil), log.entries...)
}

func (log *dhcpv6TimerLog) wait(
	t *testing.T,
	timeout time.Duration,
	match func(dhcpv6TimerObservation) bool,
) dhcpv6TimerObservation {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		for _, observation := range log.snapshot() {
			if match(observation) {
				return observation
			}
		}
		select {
		case <-log.changed:
		case err := <-log.failed:
			t.Fatal(err)
		case <-timer.C:
			t.Fatalf(
				"expected DHCPv6 message did not arrive within %s: messages=%v",
				timeout,
				log.snapshot(),
			)
		}
	}
}

// Answer Solicit and Request immediately. In late reply mode, delay Renew and Rebind. In
// silent mode, ignore both and the first Solicit after expiry.
func startDHCPv6TimerServer(t *testing.T, mode dhcpv6TimerMode) *dhcpv6TimerLog {
	t.Helper()
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{Port: 547})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	enableDHCPv6TimerTimestamps(t, listener)
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		t.Fatal(err)
	}
	if err := ipv6.NewPacketConn(listener).JoinGroup(
		link,
		&net.UDPAddr{IP: net.ParseIP("ff02::1:2")},
	); err != nil {
		t.Fatal(err)
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 2})
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, err := net.ParseCIDR(dhcpv6TimerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	observations := &dhcpv6TimerLog{
		changed: make(chan struct{}, 1),
		failed:  make(chan error, 1),
	}
	go func() {
		var earliestExpiry time.Time
		ignoredAfterExpiry := false
		buffer := make([]byte, 1500)
		control := make([]byte, unix.CmsgSpace(dhcpv6TimerTimespecSize))
		for {
			count, controlCount, flags, peer, err := listener.ReadMsgUDP(buffer, control)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					observations.fail(err)
				}
				return
			}
			received, err := dhcpv6TimerReceiveTimestamp(control[:controlCount], flags)
			if err != nil {
				observations.fail(err)
				return
			}
			request, err := dhcpv6.MessageFromBytes(buffer[:count])
			if err != nil || request.Options.ClientID() == nil || len(request.Options.IAPD()) != 1 {
				continue
			}
			observation := dhcpv6TimerObservation{
				messageType:   request.MessageType,
				transactionID: request.TransactionID,
				elapsed:       dhcpv6TimerElapsed(request),
				received:      received,
			}
			delay := time.Duration(0)
			switch request.MessageType {
			case dhcpv6.MessageTypeSolicit:
				if mode == dhcpv6TimerSilentUntilExpiry && !earliestExpiry.IsZero() &&
					!received.Before(earliestExpiry) &&
					!ignoredAfterExpiry {
					ignoredAfterExpiry = true
					observations.add(observation)
					continue
				}
			case dhcpv6.MessageTypeRequest:
				ignoredAfterExpiry = false
			case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
				if mode == dhcpv6TimerSilentUntilExpiry {
					observations.add(observation)
					continue
				}
				delay = dhcpv6TimerReplyDelay
			default:
				continue
			}
			response := dhcpv6TimerResponse(request, serverID, prefix)
			index := observations.add(observation)
			bytes := response.ToBytes()
			write := func() time.Time {
				started := time.Now().Round(0)
				_, err := listener.WriteToUDP(bytes, peer)
				completed := time.Now().Round(0)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						observations.fail(err)
					}
					return time.Time{}
				}
				observations.markReplied(index, started, completed)
				return started
			}
			if delay != 0 {
				time.AfterFunc(delay, func() { write() })
				continue
			}
			started := write()
			if request.MessageType == dhcpv6.MessageTypeRequest && !started.IsZero() {
				earliestExpiry = started.Add(dhcpv6TimerValid)
			}
		}
	}()
	return observations
}

func dhcpv6TimerResponse(
	request *dhcpv6.Message,
	serverID dhcpv6.DUID,
	prefix *net.IPNet,
) *dhcpv6.Message {
	response := &dhcpv6.Message{
		MessageType:   dhcpv6.MessageTypeReply,
		TransactionID: request.TransactionID,
	}
	if request.MessageType == dhcpv6.MessageTypeSolicit {
		response.MessageType = dhcpv6.MessageTypeAdvertise
	}
	dhcpv6.WithClientID(request.Options.ClientID())(response)
	dhcpv6.WithServerID(serverID)(response)
	prefixes := dhcpv6.Options{}
	prefixes.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefix,
		PreferredLifetime: dhcpv6TimerPreferred,
		ValidLifetime:     dhcpv6TimerValid,
	})
	response.AddOption(&dhcpv6.OptIAPD{
		IaId:    request.Options.IAPD()[0].IaId,
		T1:      dhcpv6TimerT1,
		T2:      dhcpv6TimerT2,
		Options: dhcpv6.PDOptions{Options: prefixes},
	})
	return response
}

func dhcpv6TimerElapsed(message *dhcpv6.Message) time.Duration {
	option := message.GetOneOption(dhcpv6.OptionElapsedTime)
	if option == nil || len(option.ToBytes()) != 2 {
		return -1
	}
	return time.Duration(binary.BigEndian.Uint16(option.ToBytes())) * 10 * time.Millisecond
}
