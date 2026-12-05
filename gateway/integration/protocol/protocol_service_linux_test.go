//go:build linux && protocol

package protocol_test

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

func TestCrashProtocolService(t *testing.T) {
	// A replacement DHCP server needs the old listener to close even if graceful cleanup stalls.
	const childEnv = "MWAN_CRASH_PROTOCOL_SERVICE_TEST_CHILD"
	const readyByte = 1
	if os.Getenv(childEnv) == "1" {
		signal.Ignore(syscall.SIGTERM)
		if _, err := os.Stdout.Write([]byte{readyByte}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	}

	ready, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	defer writer.Close()
	if err := ready.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	command.Env = append(os.Environ(), childEnv+"=1")
	command.Stdout, command.Stderr = writer, os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	service := testenv.ProtocolService{Name: "DHCP outage fixture", Command: command}
	var marker [1]byte
	if _, err := io.ReadFull(ready, marker[:]); err != nil || marker[0] != readyByte {
		input.Close()
		testenv.StopProtocolService(t, service)
		t.Fatalf("wait for SIGTERM ignoring child: marker=%v err=%v", marker, err)
	}

	testenv.CrashProtocolService(t, service)

	if command.ProcessState == nil {
		t.Fatal("crash returned before the child exited")
	}
	status, ok := command.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child did not exit from SIGKILL: %v", command.ProcessState)
	}
}
