//go:build linux

package host

// Linux iperf3 execution inside load-host network namespaces. Starts a single
// iperf3 server in ServerNS, snapshots LinkCounters before and after running
// the iperf3 client in ClientNS, and parses Mbps and PPS into ThroughputReport.
//
// Example:
//
//	RunThroughput launches iperf3 -s -1 inside namespace isp, runs iperf3 -c
//	with --bidir inside namespace probe, and returns Upload, Download, and
//	Total Mbps and PPS.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	iperf3Binary       = "iperf3"
	iperf3StopTimeout  = 5 * time.Second
	iperf3ReadyTimeout = 10 * time.Second
	bitsPerByte        = 8
)

var (
	errIPerf3Missing = errors.New(
		"iperf3 binary not found on this host; install the iperf3 package",
	)
	errIPerf3ServerExited = errors.New("iperf3 server exited before listening")
)

// RunThroughput runs an iperf3 server in
// spec.ServerNS and an iperf3 client in
// spec.ClientNS, combining JSON output with
// interface counter deltas.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// Calls:
//   - LinkCounters (linux.go)
//   - BuildIPerf3ClientArgs (iperf3_parse.go)
//   - ParseIPerf3JSON (iperf3_parse.go)
//
// What it does:
//  1. Starts iperf3 -s -1 in spec.ServerNS and
//     waits for its listening banner.
//  2. Snapshots LinkCounters on UploadLink and
//     DownloadLink before and after the client.
//  3. Runs iperf3 -c in spec.ClientNS and parses
//     the JSON summary into ThroughputReport.
//
// Example:
//
//	Running a 10-second bidirectional TCP test
//	returns Upload, Download, and Total Mbps and
//	PPS measured on nic0 and nic1.
func (h *LinuxHost) RunThroughput(
	ctx context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	empty := runner.ThroughputReport{
		Protocol:          spec.Protocol,
		DurationSeconds:   0,
		UploadMbps:        0,
		DownloadMbps:      0,
		TotalMbps:         0,
		UploadPPS:         0,
		DownloadPPS:       0,
		TotalPPS:          0,
		UploadRetransmits: 0,
		UDPLostPackets:    0,
		UDPPackets:        0,
		Phases:            nil,
	}

	if _, err := exec.LookPath(iperf3Binary); err != nil {
		h.logger.Error("find iperf3 failed", "err", errIPerf3Missing)

		return empty, fmt.Errorf("%w: %w", errIPerf3Missing, err)
	}

	stopServer, err := h.startIPerf3Server(ctx, spec)
	if err != nil {
		return empty, err
	}
	defer stopServer()

	uploadBefore, err := h.LinkCounters(spec.ClientNS, spec.UploadLink)
	if err != nil {
		return empty, err
	}

	downloadBefore, err := h.LinkCounters(spec.ServerNS, spec.DownloadLink)
	if err != nil {
		return empty, err
	}

	stopProgress := h.startThroughputProgress(spec, uploadBefore, downloadBefore)
	rawJSON, err := h.runIPerf3Client(ctx, spec)
	stopProgress()
	if err != nil {
		return empty, err
	}

	uploadAfter, err := h.LinkCounters(spec.ClientNS, spec.UploadLink)
	if err != nil {
		return empty, err
	}

	downloadAfter, err := h.LinkCounters(spec.ServerNS, spec.DownloadLink)
	if err != nil {
		return empty, err
	}

	uploadDelta := diffStats(uploadBefore, uploadAfter)
	downloadDelta := diffStats(downloadBefore, downloadAfter)

	return ParseIPerf3JSON(rawJSON, spec, uploadDelta, downloadDelta)
}

func (h *LinuxHost) startIPerf3Server(
	ctx context.Context,
	spec runner.ThroughputSpec,
) (func(), error) {
	serverCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))

	var stderr bytes.Buffer

	args := BuildIPerf3ServerArgs(spec)
	cmd := exec.CommandContext(serverCtx, iperf3Binary, args...)
	cmd.Stderr = &stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = iperf3StopTimeout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		h.logger.Error("open iperf3 server stdout pipe failed", "err", err)

		return nil, fmt.Errorf("open iperf3 server stdout: %w", err)
	}

	if err := h.inNS(spec.ServerNS, cmd.Start); err != nil {
		cancel()
		h.logger.Error("start iperf3 server failed", "ns", spec.ServerNS, "err", err)

		return nil, fmt.Errorf("start iperf3 server in %s: %w", spec.ServerNS, err)
	}

	ready, done := h.watchIPerf3Server(cmd, stdout)
	stop := func() {
		cancel()

		if waitErr := <-done; waitErr != nil && serverCtx.Err() == nil {
			h.logger.Error("iperf3 server exited with error", "err", waitErr)
		}
	}

	if err := h.waitIPerf3Ready(ctx, cancel, spec.ServerNS, ready, done, &stderr); err != nil {
		return nil, err
	}

	return stop, nil
}

func (h *LinuxHost) watchIPerf3Server(
	cmd *exec.Cmd,
	stdout io.ReadCloser,
) (<-chan struct{}, <-chan error) {
	ready := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error(
					"iperf3 server watcher panicked",
					"panic",
					rec,
					"err",
					errWorkerPanic,
				)
				done <- errWorkerPanic
			}
		}()

		signaled := false
		scanner := bufio.NewScanner(stdout)

		for scanner.Scan() {
			if !signaled && strings.Contains(scanner.Text(), "Server listening") {
				close(ready)
				signaled = true
			}
		}

		done <- cmd.Wait()
	}()

	return ready, done
}

func (h *LinuxHost) waitIPerf3Ready(
	ctx context.Context,
	cancel context.CancelFunc,
	nsName string,
	ready <-chan struct{},
	done <-chan error,
	stderr *bytes.Buffer,
) error {
	readyCtx, cancelReady := context.WithTimeout(ctx, iperf3ReadyTimeout)
	defer cancelReady()

	select {
	case <-ready:
		return nil
	case waitErr := <-done:
		cancel()
		h.logger.Error(
			"iperf3 server exited before listening",
			"ns",
			nsName,
			"stderr",
			stderr.String(),
			"err",
			waitErr,
		)

		return fmt.Errorf(
			"%w (%s): %w",
			errIPerf3ServerExited,
			strings.TrimSpace(stderr.String()),
			waitErr,
		)
	case <-readyCtx.Done():
		cancel()

		if waitErr := <-done; waitErr != nil {
			h.logger.Error("iperf3 server stopped after ready timeout", "err", waitErr)
		}

		h.logger.Error("wait for iperf3 server listening failed", "err", readyCtx.Err())

		return fmt.Errorf("wait for iperf3 server listening: %w", readyCtx.Err())
	}
}

func (h *LinuxHost) runIPerf3Client(
	ctx context.Context,
	spec runner.ThroughputSpec,
) ([]byte, error) {
	args := BuildIPerf3ClientArgs(spec)

	var stdout bytes.Buffer

	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, iperf3Binary, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = iperf3StopTimeout
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := h.inNS(spec.ClientNS, cmd.Start); err != nil {
		h.logger.Error("start iperf3 client failed", "ns", spec.ClientNS, "err", err)

		return nil, fmt.Errorf("start iperf3 client in %s: %w", spec.ClientNS, err)
	}

	waitErr := cmd.Wait()
	if waitErr != nil {
		// iperf3 writes structured JSON error payloads to stdout even on
		// non-zero exit; return stdout when present so ParseIPerf3JSON can
		// surface the exact iperf3 error string.
		if stdout.Len() > 0 {
			return stdout.Bytes(), nil
		}

		h.logger.Error(
			"iperf3 client failed",
			"ns",
			spec.ClientNS,
			"stderr",
			stderr.String(),
			"err",
			waitErr,
		)

		return nil, fmt.Errorf(
			"iperf3 client in %s (%s): %w",
			spec.ClientNS,
			strings.TrimSpace(stderr.String()),
			waitErr,
		)
	}

	return stdout.Bytes(), nil
}

func diffStats(before runner.LinkStats, after runner.LinkStats) runner.LinkStats {
	return runner.LinkStats{
		TxPackets: satSub(after.TxPackets, before.TxPackets),
		RxPackets: satSub(after.RxPackets, before.RxPackets),
		TxBytes:   satSub(after.TxBytes, before.TxBytes),
		RxBytes:   satSub(after.RxBytes, before.RxBytes),
		TxDrops:   satSub(after.TxDrops, before.TxDrops),
		RxDrops:   satSub(after.RxDrops, before.RxDrops),
	}
}

func satSub(after uint64, before uint64) uint64 {
	if after < before {
		return 0
	}

	return after - before
}

func (h *LinuxHost) startThroughputProgress(
	spec runner.ThroughputSpec,
	uploadBefore runner.LinkStats,
	downloadBefore runner.LinkStats,
) func() {
	if h.logger == nil {
		return func() {}
	}

	startTime := time.Now()
	prevTime := startTime
	prevUpload := uploadBefore
	prevDownload := downloadBefore

	return startProgressTicker(
		progressLogInterval,
		func() {
			now := time.Now()

			curUpload, err := h.LinkCounters(spec.ClientNS, spec.UploadLink)
			if err != nil {
				h.logger.Debug(
					"throughput progress upload link counters failed",
					"link",
					spec.UploadLink,
					"err",
					err,
				)

				return
			}

			curDownload, err := h.LinkCounters(spec.ServerNS, spec.DownloadLink)
			if err != nil {
				h.logger.Debug(
					"throughput progress download link counters failed",
					"link",
					spec.DownloadLink,
					"err",
					err,
				)

				return
			}

			tickSec := now.Sub(prevTime).Seconds()
			uploadDelta := diffStats(prevUpload, curUpload)
			downloadDelta := diffStats(prevDownload, curDownload)
			prevUpload = curUpload
			prevDownload = curDownload
			prevTime = now

			uploadMbps, downloadMbps := computeMbps(tickSec, uploadDelta, downloadDelta)
			uploadPPS, downloadPPS := computePPS(tickSec, uploadDelta, downloadDelta)

			h.logger.Info(
				"throughput progress",
				"protocol",
				spec.Protocol,
				"elapsed_s",
				now.Sub(startTime).Round(time.Millisecond).Seconds(),
				"upload_mbps",
				uploadMbps,
				"download_mbps",
				downloadMbps,
				"upload_pps",
				uploadPPS,
				"download_pps",
				downloadPPS,
			)
		},
	)
}

func computeMbps(
	duration float64,
	uploadDelta runner.LinkStats,
	downloadDelta runner.LinkStats,
) (float64, float64) {
	if duration <= 0 {
		return 0, 0
	}

	uploadBytes := downloadDelta.RxBytes
	if uploadBytes == 0 {
		uploadBytes = uploadDelta.TxBytes
	}

	downloadBytes := uploadDelta.RxBytes
	if downloadBytes == 0 {
		downloadBytes = downloadDelta.TxBytes
	}

	uploadMbps := float64(uploadBytes) * bitsPerByte / (duration * bitsPerMegabit)
	downloadMbps := float64(downloadBytes) * bitsPerByte / (duration * bitsPerMegabit)

	return uploadMbps, downloadMbps
}
