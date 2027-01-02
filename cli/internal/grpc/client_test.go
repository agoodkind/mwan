package grpcclient_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"goodkind.io/mwan/cli/internal/cli"
	grpcclient "goodkind.io/mwan/cli/internal/grpc"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const testBufconnSize = 1024 * 1024

type stubDaemonServer struct {
	mwanv1.UnimplementedMwanDaemonServer

	holdStream bool
}

func (s *stubDaemonServer) GetForwardingStatus(
	_ context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
		Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_DOWN,
	}, nil
}

func (s *stubDaemonServer) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream grpc.ServerStreamingServer[mwanv1.DaemonEvent],
) error {
	if err := stream.Send(&mwanv1.DaemonEvent{
		TimestampEpoch: 1700000300,
		Event: &mwanv1.DaemonEvent_ConfigChanged{
			ConfigChanged: &mwanv1.ConfigChangedEvent{
				OldHash: "old",
				NewHash: "new",
			},
		},
	}); err != nil {
		return err
	}

	if s.holdStream {
		<-stream.Context().Done()

		return stream.Context().Err()
	}

	return nil
}

func startStubGRPCServer(t *testing.T, server *stubDaemonServer) *grpcclient.Dialer {
	t.Helper()

	listener := bufconn.Listen(testBufconnSize)
	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, server)

	go func() {
		_ = grpcServer.Serve(listener)
	}()

	t.Cleanup(func() {
		grpcServer.Stop()
		_ = listener.Close()
	})

	return grpcclient.NewDialer(
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
}

func TestDialerUnaryAndStreamRPCs(t *testing.T) {
	t.Parallel()

	dialer := startStubGRPCServer(t, &stubDaemonServer{holdStream: false})

	err := dialer.WithClient(
		context.Background(),
		"passthrough:///bufnet",
		func(ctx context.Context, client cli.DaemonClient) error {
			resp, err := client.GetForwardingStatus(
				ctx,
				&mwanv1.GetForwardingStatusRequest{},
			)
			if err != nil {
				t.Fatalf("GetForwardingStatus failed: %v", err)
			}

			if resp.GetIpv4() != mwanv1.ForwardingState_FORWARDING_STATE_UP {
				t.Fatalf("got ipv4=%v, want UP", resp.GetIpv4())
			}

			var got []*mwanv1.DaemonEvent
			err = client.WatchEvents(
				ctx,
				&mwanv1.WatchEventsRequest{},
				func(event *mwanv1.DaemonEvent) error {
					got = append(got, event)

					return nil
				},
			)
			if err != nil {
				t.Fatalf("WatchEvents failed: %v", err)
			}

			if len(got) != 1 || got[0].GetTimestampEpoch() != 1700000300 {
				t.Fatalf("got events %+v, want 1 event at 1700000300", got)
			}

			return nil
		},
	)
	if err != nil {
		t.Fatalf("WithClient failed: %v", err)
	}
}

func TestDialerMapsStreamCancelToContextCanceled(t *testing.T) {
	t.Parallel()

	dialer := startStubGRPCServer(t, &stubDaemonServer{holdStream: true})

	ctx, cancel := context.WithCancel(context.Background())

	err := dialer.WithClient(
		ctx,
		"passthrough:///bufnet",
		func(rpcCtx context.Context, client cli.DaemonClient) error {
			return client.WatchEvents(
				rpcCtx,
				&mwanv1.WatchEventsRequest{},
				func(_ *mwanv1.DaemonEvent) error {
					cancel()

					return nil
				},
			)
		},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got err=%v, want context.Canceled", err)
	}
}
