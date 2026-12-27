//go:build linux

package host

// Linux multi-ISP weighted load-balancing traffic generator that sends
// numbered UDP packets across distinct 5-tuples from one source namespace
// and receives them across multiple candidate ISP namespaces, optionally
// echoing reply packets so OVS conntrack offloads stateful NAT flows.
//
// Example:
//
//	RunWeightedLB sends 30 UDP 5-tuples from probe (10.0.0.2:44000..44029) to
//	198.51.103.2:45000..45029 and counts flows and packets arriving in isp-a
//	and isp-b.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	weightedLBHeaderBytes  = 20
	weightedLBDefaultBytes = 256
	weightedLBMinTargets   = 2
	weightedLBMaxPort      = 65535
)

var errWeightedLBSpecInvalid = errors.New(
	"weighted LB spec requires valid SendNS, SrcIP, DstIP, positive counts, ports, and >= 2 targets",
)

type weightedLBTargetCounters struct {
	packets  atomic.Uint64
	wrongSrc atomic.Uint64
	wrongDst atomic.Uint64
	wrongTTL atomic.Uint64
	flowSeen []atomic.Bool
}

// RunWeightedLB sends FlowCount distinct UDP
// 5-tuples from spec.SendNS and collects per-ISP
// flow and packet counts across spec.Targets.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	multiISPWeightedLBAction (internal/tests/ovs/multi_isp_weighted_lb.go)
//
// What it does:
//  1. Validates spec and opens FlowCount sender
//     sockets in SendNS plus FlowCount receiver
//     sockets in each target namespace.
//  2. Starts target receivers (echoing replies
//     when SendReply is true) and sender loops.
//  3. Drains for 250ms and returns aggregate and
//     per-target flow/packet counts.
//
// Example:
//
//	With 30 flows over a 2:1 OVS select group,
//	returns per-target flow and packet counts for
//	isp-a and isp-b with zero lost packets.
func (h *LinuxHost) RunWeightedLB(
	ctx context.Context,
	spec runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	if err := validateWeightedLBSpec(spec); err != nil {
		h.logger.Error("invalid weighted LB spec", "err", err)

		return emptyWeightedLBReport(), err
	}

	runID, err := h.randomRunID()
	if err != nil {
		return emptyWeightedLBReport(), err
	}

	sendSocks, targetSocks, closeAll, err := h.openWeightedLBSockets(ctx, spec)
	if err != nil {
		return emptyWeightedLBReport(), err
	}
	defer closeAll()

	targetCounts := newWeightedLBTargetCounters(len(spec.Targets), spec.FlowCount)
	var totalSent atomic.Uint64
	var sendErrors atomic.Uint64
	var repliesReceived atomic.Uint64

	recvDone := make(chan struct{})
	var recvWG sync.WaitGroup

	h.startWeightedLBReceivers(
		runID,
		spec,
		sendSocks,
		targetSocks,
		targetCounts,
		&repliesReceived,
		recvDone,
		&recvWG,
	)

	var sendWG sync.WaitGroup
	h.startWeightedLBSenders(ctx, runID, spec, sendSocks, &totalSent, &sendErrors, &sendWG)

	sendWG.Wait()
	drainTimer := time.NewTimer(drainWindow)
	<-drainTimer.C
	close(recvDone)
	closeAll()
	recvWG.Wait()

	return buildWeightedLBReport(
		spec,
		targetCounts,
		totalSent.Load(),
		sendErrors.Load(),
		repliesReceived.Load(),
	), nil
}

func emptyWeightedLBReport() runner.WeightedLBReport {
	return runner.WeightedLBReport{
		TotalSent:       0,
		SendErrors:      0,
		TotalReceived:   0,
		Lost:            0,
		RepliesReceived: 0,
		WrongSrc:        0,
		WrongDst:        0,
		WrongTTL:        0,
		Targets:         nil,
	}
}

func validateWeightedLBSpec(spec runner.WeightedLBSpec) error {
	if spec.SendNS == "" || !spec.SrcIP.IsValid() || !spec.DstIP.IsValid() {
		return errWeightedLBSpecInvalid
	}

	if spec.FlowCount <= 0 || spec.PacketsPerFlow <= 0 || spec.RatePPSPerFlow <= 0 {
		return errWeightedLBSpecInvalid
	}

	if spec.BaseSrcPort == 0 || spec.BaseDstPort == 0 {
		return errWeightedLBSpecInvalid
	}

	if int(spec.BaseSrcPort)+spec.FlowCount-1 > weightedLBMaxPort ||
		int(spec.BaseDstPort)+spec.FlowCount-1 > weightedLBMaxPort {
		return errWeightedLBSpecInvalid
	}

	if len(spec.Targets) < weightedLBMinTargets {
		return errWeightedLBSpecInvalid
	}

	for _, target := range spec.Targets {
		if target.Namespace == "" || !target.ExpectedSrcIP.IsValid() {
			return errWeightedLBSpecInvalid
		}
	}

	return nil
}

func newWeightedLBTargetCounters(targetCount int, flowCount int) []weightedLBTargetCounters {
	counters := make([]weightedLBTargetCounters, targetCount)
	for idx := range counters {
		counters[idx].flowSeen = make([]atomic.Bool, flowCount)
	}

	return counters
}

func (h *LinuxHost) openWeightedLBSockets(
	ctx context.Context,
	spec runner.WeightedLBSpec,
) ([]*streamSocket, [][]*streamSocket, func(), error) {
	sendSocks := make([]*streamSocket, 0, spec.FlowCount)
	targetSocks := make([][]*streamSocket, len(spec.Targets))

	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			for _, sock := range sendSocks {
				_ = sock.conn.Close()
			}

			for _, perTarget := range targetSocks {
				for _, sock := range perTarget {
					_ = sock.conn.Close()
				}
			}
		})
	}

	sendTTL := spec.SendTTL
	if sendTTL <= 0 {
		sendTTL = 64
	}

	for flowIdx := range spec.FlowCount {
		bindAddr := netip.AddrPortFrom(spec.SrcIP, spec.BaseSrcPort+uint16(flowIdx))
		sock, err := h.openOneSocket(ctx, spec.SendNS, bindAddr, sendTTL, 0)
		if err != nil {
			closeAll()

			return nil, nil, nil, err
		}

		sendSocks = append(sendSocks, sock)
	}

	for targetIdx, target := range spec.Targets {
		perTarget := make([]*streamSocket, 0, spec.FlowCount)
		for flowIdx := range spec.FlowCount {
			bindAddr := netip.AddrPortFrom(spec.DstIP, spec.BaseDstPort+uint16(flowIdx))
			sock, err := h.openOneSocket(ctx, target.Namespace, bindAddr, sendTTL, 0)
			if err != nil {
				closeAll()

				return nil, nil, nil, err
			}

			perTarget = append(perTarget, sock)
		}

		targetSocks[targetIdx] = perTarget
	}

	return sendSocks, targetSocks, closeAll, nil
}

func (h *LinuxHost) startWeightedLBReceivers(
	runID uint64,
	spec runner.WeightedLBSpec,
	sendSocks []*streamSocket,
	targetSocks [][]*streamSocket,
	targetCounts []weightedLBTargetCounters,
	repliesReceived *atomic.Uint64,
	recvDone <-chan struct{},
	recvWG *sync.WaitGroup,
) {
	for targetIdx, target := range spec.Targets {
		for flowIdx := range spec.FlowCount {
			sock := targetSocks[targetIdx][flowIdx]
			recvWG.Add(1)
			go func(
				tCfg runner.WeightedLBTarget,
				fIdx int,
				targetSock *streamSocket,
				cnt *weightedLBTargetCounters,
			) {
				defer func() {
					if rec := recover(); rec != nil {
						h.logger.Error(
							"weighted LB target receiver panicked",
							"ns",
							tCfg.Namespace,
							"panic",
							rec,
							"err",
							errWorkerPanic,
						)
					}
				}()
				defer recvWG.Done()
				h.readWeightedLBTargetLoop(runID, fIdx, spec, tCfg, targetSock, cnt, recvDone)
			}(
				target,
				flowIdx,
				sock,
				&targetCounts[targetIdx],
			)
		}
	}

	if !spec.SendReply {
		return
	}

	for flowIdx := range spec.FlowCount {
		sock := sendSocks[flowIdx]
		recvWG.Add(1)
		go func(replySock *streamSocket) {
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"weighted LB reply receiver panicked",
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()
			defer recvWG.Done()
			h.readWeightedLBReplyLoop(runID, replySock, repliesReceived, recvDone)
		}(
			sock,
		)
	}
}

func (h *LinuxHost) readWeightedLBTargetLoop(
	runID uint64,
	flowIdx int,
	spec runner.WeightedLBSpec,
	target runner.WeightedLBTarget,
	sock *streamSocket,
	cnt *weightedLBTargetCounters,
	done <-chan struct{},
) {
	buf := make([]byte, maxUDPBufferBytes)
	seen := make(map[uint64]struct{}, spec.PacketsPerFlow)

	for {
		select {
		case <-done:
			return
		default:
		}

		readBytes, src, dst, ttl, err := h.readWithMeta(sock, buf)
		if err != nil {
			return
		}

		if readBytes < weightedLBHeaderBytes {
			continue
		}

		if binary.BigEndian.Uint64(buf[0:8]) != runID {
			continue
		}

		if int(binary.BigEndian.Uint32(buf[8:12])) != flowIdx {
			continue
		}

		seq := binary.BigEndian.Uint64(buf[12:20])
		if _, dup := seen[seq]; dup {
			continue
		}

		seen[seq] = struct{}{}
		cnt.flowSeen[flowIdx].Store(true)
		cnt.packets.Add(1)

		if src.Addr() != target.ExpectedSrcIP {
			cnt.wrongSrc.Add(1)
		}

		if dst != spec.DstIP {
			cnt.wrongDst.Add(1)
		}

		if spec.ExpectedTTL > 0 && ttl != spec.ExpectedTTL {
			cnt.wrongTTL.Add(1)
		}

		if spec.SendReply && src.IsValid() {
			_, _ = sock.conn.WriteTo(buf[:readBytes], net.UDPAddrFromAddrPort(src))
		}
	}
}

func (h *LinuxHost) readWeightedLBReplyLoop(
	runID uint64,
	sock *streamSocket,
	repliesReceived *atomic.Uint64,
	done <-chan struct{},
) {
	buf := make([]byte, maxUDPBufferBytes)

	for {
		select {
		case <-done:
			return
		default:
		}

		readBytes, _, _, _, err := h.readWithMeta(sock, buf)
		if err != nil {
			return
		}

		if readBytes < weightedLBHeaderBytes {
			continue
		}

		if binary.BigEndian.Uint64(buf[0:8]) != runID {
			continue
		}

		repliesReceived.Add(1)
	}
}

func (h *LinuxHost) startWeightedLBSenders(
	ctx context.Context,
	runID uint64,
	spec runner.WeightedLBSpec,
	sendSocks []*streamSocket,
	totalSent *atomic.Uint64,
	sendErrors *atomic.Uint64,
	sendWG *sync.WaitGroup,
) {
	payloadSize := spec.PayloadBytes
	if payloadSize < weightedLBHeaderBytes {
		payloadSize = weightedLBDefaultBytes
	}

	interval := time.Second / time.Duration(spec.RatePPSPerFlow)

	var flowID uint32

	for flowIdx := range spec.FlowCount {
		sock := sendSocks[flowIdx]
		dstAddr := net.UDPAddrFromAddrPort(
			netip.AddrPortFrom(spec.DstIP, spec.BaseDstPort+uint16(flowIdx)),
		)
		currentFlowID := flowID
		flowID++

		sendWG.Add(1)
		go func(fID uint32, sendSock *streamSocket, dst *net.UDPAddr) {
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"weighted LB sender panicked",
						"flow",
						fID,
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()
			defer sendWG.Done()
			sendWeightedLBFlow(
				ctx,
				runID,
				fID,
				spec.PacketsPerFlow,
				payloadSize,
				interval,
				sendSock,
				dst,
				totalSent,
				sendErrors,
			)
		}(
			currentFlowID,
			sock,
			dstAddr,
		)
	}
}

func sendWeightedLBFlow(
	ctx context.Context,
	runID uint64,
	flowID uint32,
	packetCount int,
	payloadSize int,
	interval time.Duration,
	sock *streamSocket,
	dst *net.UDPAddr,
	totalSent *atomic.Uint64,
	sendErrors *atomic.Uint64,
) {
	buf := make([]byte, payloadSize)
	binary.BigEndian.PutUint64(buf[0:8], runID)
	binary.BigEndian.PutUint32(buf[8:12], flowID)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var seq uint64

	for range packetCount {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			seq++
			binary.BigEndian.PutUint64(buf[12:20], seq)

			if _, err := sock.conn.WriteTo(buf, dst); err != nil {
				sendErrors.Add(1)
			} else {
				totalSent.Add(1)
			}
		}
	}
}

func buildWeightedLBReport(
	spec runner.WeightedLBSpec,
	targetCounts []weightedLBTargetCounters,
	totalSent uint64,
	sendErrors uint64,
	repliesReceived uint64,
) runner.WeightedLBReport {
	targets := make([]runner.WeightedLBTargetReport, len(spec.Targets))
	var totalReceived uint64
	var wrongSrc uint64
	var wrongDst uint64
	var wrongTTL uint64

	for idx, target := range spec.Targets {
		flows := 0

		for flowIdx := range spec.FlowCount {
			if targetCounts[idx].flowSeen[flowIdx].Load() {
				flows++
			}
		}

		pkts := targetCounts[idx].packets.Load()
		wSrc := targetCounts[idx].wrongSrc.Load()
		wDst := targetCounts[idx].wrongDst.Load()
		wTTL := targetCounts[idx].wrongTTL.Load()

		totalReceived += pkts
		wrongSrc += wSrc
		wrongDst += wDst
		wrongTTL += wTTL

		targets[idx] = runner.WeightedLBTargetReport{
			Namespace: target.Namespace,
			Flows:     flows,
			Packets:   pkts,
			WrongSrc:  wSrc,
			WrongDst:  wDst,
			WrongTTL:  wTTL,
		}
	}

	lost := uint64(0)
	if totalSent > totalReceived {
		lost = totalSent - totalReceived
	}

	return runner.WeightedLBReport{
		TotalSent:       totalSent,
		SendErrors:      sendErrors,
		TotalReceived:   totalReceived,
		Lost:            lost,
		RepliesReceived: repliesReceived,
		WrongSrc:        wrongSrc,
		WrongDst:        wrongDst,
		WrongTTL:        wrongTTL,
		Targets:         targets,
	}
}
