//go:build linux && protocol

package protocol_test

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"golang.org/x/net/ipv6"
)

type dhcpv6IAReply struct {
	sent time.Time
	err  error
}

func startDHCPv6IAUnequalServer(t *testing.T, shorten <-chan struct{}) (<-chan dhcpv6IAReply, func()) {
	t.Helper()
	listener, err := net.ListenPacket("udp6", "[::]:547")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stop := func() {
		cancel()
		listener.Close()
	}
	t.Cleanup(stop)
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
	if err := listener.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 3})
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, err := net.ParseCIDR(dhcpv6TimerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan dhcpv6IAReply, 2)
	go func() {
		defer listener.Close()
		buffer := make([]byte, 1500)
		acquired := false
		for {
			count, peer, err := listener.ReadFrom(buffer)
			if err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			request, err := dhcpv6.MessageFromBytes(buffer[:count])
			if err != nil {
				continue
			}
			renewing := request.MessageType == dhcpv6.MessageTypeRenew
			if !renewing && request.MessageType != dhcpv6.MessageTypeSolicit &&
				request.MessageType != dhcpv6.MessageTypeRequest {
				continue
			}
			if acquired != renewing {
				continue
			}
			response, err := dhcpv6IAUnequalResponse(request, serverID, prefix, shorten != nil && !renewing)
			if err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			if renewing {
				select {
				case <-shorten:
				case <-ctx.Done():
					return
				}
			}
			if _, err := listener.WriteTo(response.ToBytes(), peer); err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			if response.MessageType == dhcpv6.MessageTypeReply {
				replies <- dhcpv6IAReply{sent: time.Now()}
				if shorten == nil || renewing {
					return
				}
				acquired = true
			}
		}
	}()
	return replies, stop
}

func dhcpv6IAUnequalResponse(
	request *dhcpv6.Message,
	serverID dhcpv6.DUID,
	prefix *net.IPNet,
	long bool,
) (*dhcpv6.Message, error) {
	prefixes := request.Options.IAPD()
	addresses := request.Options.IANA()
	if len(prefixes) != 1 || len(addresses) != 1 || request.Options.ClientID() == nil {
		return nil, fmt.Errorf(
			"%s requested %d IA_PD and %d IA_NA associations",
			request.MessageType, len(prefixes), len(addresses),
		)
	}
	response := &dhcpv6.Message{
		MessageType:   dhcpv6.MessageTypeReply,
		TransactionID: request.TransactionID,
	}
	if request.MessageType == dhcpv6.MessageTypeSolicit {
		response.MessageType = dhcpv6.MessageTypeAdvertise
	}
	dhcpv6.WithClientID(request.Options.ClientID())(response)
	dhcpv6.WithServerID(serverID)(response)
	response.AddOption(&dhcpv6.OptionGeneric{
		OptionCode: dhcpv6.OptionSolMaxRT,
		OptionData: []byte{0, 0, 0, 60},
	})
	prefixPreferred, prefixValid := 20*time.Second, 30*time.Second
	prefixT2, addressT2 := 20*time.Second, 4*time.Second
	addressPreferred, addressValid := 2*time.Second, dhcpv6ExpiryValidAfter
	if long {
		// Keep the first Renew exchange open while the daemon installs initial routing.
		prefixPreferred, prefixValid = 60*time.Second, 90*time.Second
		prefixT2, addressT2 = 60*time.Second, 60*time.Second
		addressPreferred, addressValid = 60*time.Second, 90*time.Second
	}
	prefixOptions := dhcpv6.PDOptions{}
	prefixOptions.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefix,
		PreferredLifetime: prefixPreferred,
		ValidLifetime:     prefixValid,
	})
	response.AddOption(&dhcpv6.OptIAPD{
		IaId:    prefixes[0].IaId,
		T1:      10 * time.Second,
		T2:      prefixT2,
		Options: prefixOptions,
	})
	addressOptions := dhcpv6.IdentityOptions{}
	addressOptions.Add(&dhcpv6.OptIAAddress{
		IPv6Addr:          net.ParseIP("2001:db8:30::100"),
		PreferredLifetime: addressPreferred,
		ValidLifetime:     addressValid,
	})
	response.AddOption(&dhcpv6.OptIANA{
		IaId:    addresses[0].IaId,
		T1:      2 * time.Second,
		T2:      addressT2,
		Options: addressOptions,
	})
	return response, nil
}

func waitDHCPv6IAReply(t *testing.T, replies <-chan dhcpv6IAReply, exchange string) time.Time {
	t.Helper()
	select {
	case reply := <-replies:
		if reply.err != nil {
			t.Fatalf("serve DHCPv6 %s with IA_NA and IA_PD: %v", exchange, reply.err)
		}
		return reply.sent
	case <-time.After(15 * time.Second):
		t.Fatalf("DHCPv6 %s with IA_NA and IA_PD did not complete", exchange)
		return time.Time{}
	}
}
