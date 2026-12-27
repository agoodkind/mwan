package gateway

// Bridge validation checks Open vSwitch (OVS)
// bridges on the gateway before setup. Each port
// can belong to only one OVS bridge, and OVS
// keeps a bridge after mwan-daemon stops.
//
// Example:
//
//	When port p0 belongs to bridge ovsbr1,
//	fieldtest stops before modifying gateway files
//	and reports that p0 is in ovsbr1.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

const ovsTimeoutFlag = "--timeout=30"

var (
	errBridgeMissing  = errors.New("network.json does not define an OVS bridge with ports")
	errPortInUseByOVS = errors.New("gateway port is already attached to another OVS bridge")
)

// testBridge stores the OVS bridge name and port
// list declared in a test network.json file.
type testBridge struct {
	name  string
	ports []string
}

// networkDocument decodes only the OVS bridge
// name and port names from network.json.
type networkDocument struct {
	Interfaces struct {
		OVS struct {
			Bridge string `json:"bridge"`
			Ports  []struct {
				Name string `json:"name"`
			} `json:"port"`
		} `json:"goodkind-mwan-steering:ovs"`
	} `json:"ietf-interfaces:interfaces"`
}

func parseTestBridge(networkJSON []byte, logger *slog.Logger) (testBridge, error) {
	var document networkDocument
	if err := json.Unmarshal(networkJSON, &document); err != nil {
		logger.Error("parse network.json failed", "err", err)

		return testBridge{}, fmt.Errorf("parse network.json: %w", err)
	}

	ovs := document.Interfaces.OVS
	if ovs.Bridge == "" || len(ovs.Ports) == 0 {
		logger.Error("test OVS bridge missing from network.json", "err", errBridgeMissing)

		return testBridge{}, errBridgeMissing
	}

	ports := make([]string, 0, len(ovs.Ports))
	for _, port := range ovs.Ports {
		ports = append(ports, port.Name)
	}

	return testBridge{name: ovs.Bridge, ports: ports}, nil
}

// checkPorts returns an error when another OVS
// bridge contains a port required by the test.
// The error lists every conflicting port.
func (b testBridge) checkPorts(bridges map[string][]string, logger *slog.Logger) error {
	var conflicts []string

	for name, ports := range bridges {
		if name == b.name {
			continue
		}

		for _, port := range ports {
			if slices.Contains(b.ports, port) {
				conflicts = append(conflicts, port+" is in "+name)
			}
		}
	}

	if len(conflicts) == 0 {
		return nil
	}

	slices.Sort(conflicts)
	detail := strings.Join(conflicts, ", ")
	logger.Error(
		"gateway port attached to another OVS bridge",
		"ports",
		detail,
		"err",
		errPortInUseByOVS,
	)

	return fmt.Errorf("%w: %s", errPortInUseByOVS, detail)
}

// checkBridges returns the OVS bridge name for
// undo to delete, or an empty string when that
// bridge already existed before the test.
func (s *remoteShell) checkBridges(networkJSON []byte) (string, error) {
	bridge, err := parseTestBridge(networkJSON, s.logger)
	if err != nil {
		return "", err
	}

	bridges, err := s.readBridges()
	if err != nil {
		return "", err
	}

	if err := bridge.checkPorts(bridges, s.logger); err != nil {
		return "", err
	}

	if _, exists := bridges[bridge.name]; exists {
		return "", nil
	}

	return bridge.name, nil
}

// readBridges returns a map from each OVS bridge
// name on the gateway to its attached ports.
func (s *remoteShell) readBridges() (map[string][]string, error) {
	output, err := s.run(nil, "sudo", "ovs-vsctl", ovsTimeoutFlag, "list-br")
	if err != nil {
		return nil, err
	}

	bridges := make(map[string][]string)

	for name := range strings.FieldsSeq(string(output)) {
		ports, err := s.run(nil, "sudo", "ovs-vsctl", ovsTimeoutFlag, "list-ports", name)
		if err != nil {
			return nil, err
		}

		bridges[name] = strings.Fields(string(ports))
	}

	return bridges, nil
}

// deleteBridge stops mwan-daemon before deleting
// name. A running mwan-daemon recreates its OVS
// bridge immediately after deletion.
func (s *remoteShell) deleteBridge(name string) error {
	if err := s.stopDaemon(); err != nil {
		return err
	}

	_, err := s.run(nil, "sudo", "ovs-vsctl", ovsTimeoutFlag, "--if-exists", "del-br", name)

	return err
}

func (s *remoteShell) dumpFlows(bridge string) ([]byte, error) {
	return s.run(nil, "sudo", "ovs-ofctl", "-O", "OpenFlow15", "dump-flows", bridge)
}
