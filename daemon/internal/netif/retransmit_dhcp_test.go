package netif

// DHCPv4 retransmission tests verify that acquire and restartAttempt resend
// unanswered DISCOVER and INIT-REBOOT REQUEST messages within their overall
// attempt timeouts instead of waiting for the full attempt deadline.
//
// Example:
//
//	When the first DHCPDISCOVER is dropped while OVS installs ingress rules,
//	DHCPClient resends DISCOVER after RetransmitTimeout (1s) and binds the
//	lease within DiscoverTimeout (10s).

import (
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func TestDHCPAcquireRetransmitsWithinDiscoverTimeout(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			offered := net.IPv4(203, 0, 113, 10)
			server := net.IPv4(203, 0, 113, 1)
			var discovers atomic.Int32

			client := newDHCPTimingClient(
				t,
				time.Minute,
				func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
					switch packet.MessageType() {
					case dhcpv4.MessageTypeDiscover:
						if discovers.Add(1) == 1 {
							return
						}

						reply, err := dhcpv4.NewReplyFromRequest(
							packet,
							dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
							dhcpv4.WithYourIP(offered),
							dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
							dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
							dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
						)
						if err != nil {
							t.Error(err)

							return
						}

						send(reply)
					case dhcpv4.MessageTypeRequest:
						reply, err := dhcpv4.NewReplyFromRequest(
							packet,
							dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
							dhcpv4.WithYourIP(offered),
							dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
							dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
							dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
						)
						if err != nil {
							t.Error(err)

							return
						}

						send(reply)
					default:
					}
				},
			)
			client.cfg.DiscoverTimeout = defaultDHCPDiscoverTimeout
			client.cfg.RequestTimeout = defaultDHCPRequestTimeout
			client.cfg.RetransmitTimeout = defaultDHCPRetransmitTimeout

			acquired, err := client.acquire(t.Context())
			if err != nil {
				t.Fatalf("acquire() failed after dropped initial DISCOVER: %v", err)
			}

			if got := discovers.Load(); got < 2 {
				t.Fatalf("DISCOVER count = %d, want at least 2", got)
			}

			if !acquired.lease.ACK.YourIPAddr.Equal(offered) {
				t.Fatalf("acquired IP = %s, want %s", acquired.lease.ACK.YourIPAddr, offered)
			}
		},
	)
}

func TestDHCPRestartAttemptRetransmitsWithinRequestTimeout(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			requested := net.IPv4(203, 0, 113, 10)
			server := net.IPv4(203, 0, 113, 1)
			var requests atomic.Int32

			client := newDHCPTimingClient(
				t,
				time.Minute,
				func(packet *dhcpv4.DHCPv4, send func(*dhcpv4.DHCPv4)) {
					if packet.MessageType() != dhcpv4.MessageTypeRequest {
						return
					}

					if requests.Add(1) == 1 {
						return
					}

					reply, err := dhcpv4.NewReplyFromRequest(
						packet,
						dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
						dhcpv4.WithYourIP(requested),
						dhcpv4.WithOption(dhcpv4.OptServerIdentifier(server)),
						dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
						dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Minute)),
					)
					if err != nil {
						t.Error(err)

						return
					}

					send(reply)
				},
			)
			client.cfg.RequestTimeout = defaultDHCPRequestTimeout
			client.cfg.RetransmitTimeout = defaultDHCPRetransmitTimeout

			cached := LeaseInfo{
				IP:               requested,
				LinkHardwareAddr: client.origin.LinkHardwareAddr,
				ExpiresAt:        time.Now().Add(time.Hour),
			}

			acquired, err := client.restartAttempt(t.Context(), cached)
			if err != nil {
				t.Fatalf("restartAttempt() failed after dropped initial REQUEST: %v", err)
			}

			if got := requests.Load(); got < 2 {
				t.Fatalf("REQUEST count = %d, want at least 2", got)
			}

			if !acquired.lease.ACK.YourIPAddr.Equal(requested) {
				t.Fatalf("acquired IP = %s, want %s", acquired.lease.ACK.YourIPAddr, requested)
			}
		},
	)
}
