//go:build linux

package bpf

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
)

type packetHeader string

const (
	headerEthernet packetHeader = "ether"
	headerLoopback packetHeader = "loopback"
	headerNone     packetHeader = "none"
	headerTunnel   packetHeader = "tunnel"
	headerTunnel6  packetHeader = "tunnel6"
	headerSIT      packetHeader = "sit"
	headerIPIP     packetHeader = "ipip"
	headerPPP      packetHeader = "ppp"
	headerRawIP    packetHeader = "rawip"
)

const (
	filterPriority       = 45010
	filterHandle         = 0x4e50
	bitsPerByte          = 8
	maxBitOffsetInByte   = 7
	clsactMajorHandle    = 0xffff
	attachmentDirections = 2
	clsactQdiscType      = "clsact"
	ingressQdiscType     = "ingress"
)

var (
	errExceedsMaxPairs      = errors.New("NPTv6 interface exceeds maximum prefix pairs")
	errUnsupportedHeader    = errors.New("NPTv6 interface has unsupported packet header")
	errDuplicatePairID      = errors.New("NPTv6 interface repeats prefix pair")
	errUnencodablePrefixLen = errors.New("NPTv6 pair has an unencodable prefix length")
	errPriorityInUse        = errors.New("NPTv6 filter priority is already used")
	errProgramIDNotReported = errors.New("kernel did not report NPTv6 program identity")
	errAttachedProgramDiff  = errors.New("NPTv6 attached program differs from desired program")
	errAttachmentAbsent     = errors.New("NPTv6 attachment is absent")
	errInvalidIfIndex       = errors.New(
		"interface index is outside the Linux interface index range",
	)
	errDuplicateInterface    = errors.New("duplicate NPTv6 interface")
	errPolicyMapDiffers      = errors.New("NPTv6 policy map differs from desired policy")
	errObsoletePolicyRemains = errors.New("obsolete NPTv6 policy remains installed")
	errTranslatorClosed      = errors.New("NPTv6 translator is closed")
)

// Translator prevents use of closed program descriptors by serializing
// Reconcile and Close.
type Translator struct {
	mu           sync.Mutex
	objects      nptObjects
	previous     *nptObjects
	pinDirectory string
	pinsReplaced bool
	closed       bool
}

// New loads the embedded NPTv6 eBPF classifier programs and policy map during
// npt.Module initialization.
//
// It opens any compatible previous generation pinned under /sys/fs/bpf/mwan
// so edge verification can inspect surviving filters across restarts. It
// returns an error if the kernel rejects loading the eBPF collection.
//
// For example, after `systemctl restart mwan-daemon` on a gateway with NPTv6:
//
//   - New loads fresh npt_ingress and npt_egress programs and a policy map.
//   - Existing pins in /sys/fs/bpf/mwan stay open until Reconcile replaces.
func New() (*Translator, error) {
	return newTranslator(defaultPinDirectory)
}

func newTranslator(pinDirectory string) (*Translator, error) {
	translator := &Translator{
		mu:           sync.Mutex{},
		objects:      nptObjects{NptEgress: nil, NptIngress: nil, Policies: nil},
		previous:     nil,
		pinDirectory: pinDirectory,
		pinsReplaced: false,
		closed:       false,
	}
	if err := loadNptObjects(&translator.objects, nil); err != nil {
		slog.Error("NPTv6 eBPF programs could not be loaded", "err", err)

		return nil, fmt.Errorf("load NPTv6 programs: %w", err)
	}

	translator.adoptPinnedObjects()

	return translator, nil
}

func policyValue(policy InterfacePolicy, link netlink.Link) (nptPolicy, error) {
	var value nptPolicy
	pairCount := len(policy.Pairs)
	if pairCount > MaxPairs {
		slog.Warn("npt: policy exceeds max pairs", "interface", policy.IfIndex, "count", pairCount)

		return value, fmt.Errorf(
			"interface %d (limit %d): %w",
			policy.IfIndex,
			MaxPairs,
			errExceedsMaxPairs,
		)
	}

	value.Count = uint32(pairCount)
	if policy.Internal {
		value.Internal = 1
	}

	switch packetHeader(link.Attrs().EncapType) {
	case headerEthernet, headerLoopback:
		value.Ethernet = 1
	case headerNone, headerTunnel, headerTunnel6, headerSIT, headerIPIP, headerPPP, headerRawIP:
	default:
		return value, fmt.Errorf(
			"interface %d (%q): %w",
			policy.IfIndex,
			link.Attrs().EncapType,
			errUnsupportedHeader,
		)
	}

	identities := make(map[uint16]struct{}, len(policy.Pairs))
	for index, pair := range policy.Pairs {
		if _, exists := identities[pair.ID]; exists {
			return value, fmt.Errorf(
				"interface %d pair %d: %w",
				policy.IfIndex,
				pair.ID,
				errDuplicatePairID,
			)
		}

		identities[pair.ID] = struct{}{}
		mapped, err := pairValue(pair)
		if err != nil {
			return value, err
		}

		value.Pairs[index] = mapped
		value.IngressOrder[index] = uint8(index)
		value.EgressOrder[index] = uint8(index)
	}

	sort.SliceStable(
		value.IngressOrder[:len(policy.Pairs)],
		func(i, j int) bool {
			left := value.Pairs[value.IngressOrder[i]].ExternalBits
			right := value.Pairs[value.IngressOrder[j]].ExternalBits

			return left > right
		},
	)
	sort.SliceStable(
		value.EgressOrder[:len(policy.Pairs)],
		func(i, j int) bool {
			left := value.Pairs[value.EgressOrder[i]].InternalBits
			right := value.Pairs[value.EgressOrder[j]].InternalBits

			return left > right
		},
	)

	return value, nil
}

func pairValue(pair nptpolicy.PrefixPair) (nptPair, error) {
	var mapped nptPair
	if err := nptpolicy.ValidatePair(pair); err != nil {
		slog.Error("NPTv6 pair validation failed", "err", err)

		return mapped, fmt.Errorf("validate NPTv6 pair: %w", err)
	}

	internalBits, externalBits := pair.Internal.Bits(), pair.External.Bits()
	if internalBits < 0 || internalBits > MaxPairs || externalBits < 0 || externalBits > MaxPairs {
		return mapped, fmt.Errorf("pair %d: %w", pair.ID, errUnencodablePrefixLen)
	}

	mapped.Internal = pair.Internal.Addr().As16()
	mapped.External = pair.External.Addr().As16()
	mapped.ID = pair.ID
	mapped.InternalBits = uint8(internalBits)
	mapped.ExternalBits = uint8(externalBits)
	mapped.ForwardAdjustment = nptpolicy.Adjustment(pair.Internal, pair.External)
	mapped.ReverseAdjustment = nptpolicy.Adjustment(pair.External, pair.Internal)

	for bit := range max(internalBits, externalBits) {
		mapped.Mask[bit/bitsPerByte] |= 1 << (maxBitOffsetInByte - bit%bitsPerByte)
	}

	for i, address := range pair.SourceExceptions {
		mapped.SourceExceptions[i] = address.As16()
		mapped.SourceCount++
	}

	for i, address := range pair.DestinationExceptions {
		mapped.DestinationExceptions[i] = address.As16()
		mapped.DestinationCount++
	}

	return mapped, nil
}

func filterParent(direction Direction) uint32 {
	if direction == Ingress {
		return netlink.HANDLE_MIN_INGRESS
	}

	return netlink.HANDLE_MIN_EGRESS
}

func filterName(direction Direction) string { return "mwan-npt-" + string(direction) }

func ownedFilter(filter netlink.Filter, direction Direction) bool {
	bpfFilter, ok := filter.(*netlink.BpfFilter)

	return ok && bpfFilter.Name == filterName(direction) && bpfFilter.Handle == filterHandle &&
		bpfFilter.Priority == filterPriority
}

func installFilter(
	link netlink.Link,
	direction Direction,
	program *ebpf.Program,
	policies *ebpf.Map,
) error {
	identity, err := ReadNativeProgramID(program, policies)
	if err != nil {
		return err
	}

	filters, err := netlink.FilterList(link, filterParent(direction))
	if err != nil {
		slog.Error(
			"NPTv6 filters could not be read",
			"interface",
			link.Attrs().Index,
			"direction",
			direction,
			"err",
			err,
		)

		return fmt.Errorf("list NPTv6 filters: %w", err)
	}

	for _, filter := range filters {
		if filter.Attrs().Priority == filterPriority && !ownedFilter(filter, direction) {
			return fmt.Errorf(
				"interface %d %s priority %d: %w",
				link.Attrs().Index,
				direction,
				filterPriority,
				errPriorityInUse,
			)
		}

		if actual, ok := filter.(*netlink.BpfFilter); ok && ownedFilter(actual, direction) &&
			actual.Id == int(identity) &&
			actual.DirectAction &&
			actual.Protocol == unix.ETH_P_ALL &&
			actual.ClassId == 0 &&
			(actual.Chain == nil || *actual.Chain == 0) {
			return nil
		}
	}

	filterAttrs := netlink.FilterAttrs{
		LinkIndex: link.Attrs().Index,
		Parent:    filterParent(direction),
		Handle:    filterHandle,
		Priority:  filterPriority,
		Protocol:  unix.ETH_P_ALL,
	}
	if err := netlink.FilterReplace(&netlink.BpfFilter{
		FilterAttrs:  filterAttrs,
		Fd:           program.FD(),
		Name:         filterName(direction),
		DirectAction: true,
	}); err != nil {
		slog.Error(
			"NPTv6 filter replacement failed",
			"interface",
			link.Attrs().Index,
			"direction",
			direction,
			"err",
			err,
		)

		return fmt.Errorf("replace NPTv6 filter: %w", err)
	}

	return nil
}

func readFilter(link netlink.Link, direction Direction, program *ebpf.Program) error {
	info, err := program.Info()
	if err != nil {
		slog.Error("NPTv6 program identity could not be read", "err", err)

		return fmt.Errorf("read NPTv6 program identity: %w", err)
	}

	expectedID, ok := info.ID()
	if !ok {
		return errProgramIDNotReported
	}

	filters, err := netlink.FilterList(link, filterParent(direction))
	if err != nil {
		slog.Error(
			"NPTv6 filters could not be read",
			"interface",
			link.Attrs().Index,
			"direction",
			direction,
			"err",
			err,
		)

		return fmt.Errorf("list NPTv6 filters: %w", err)
	}

	for _, filter := range filters {
		actual, ok := filter.(*netlink.BpfFilter)
		if ok && ownedFilter(actual, direction) {
			if actual.Id != int(expectedID) || !actual.DirectAction ||
				actual.Protocol != unix.ETH_P_ALL {
				return fmt.Errorf(
					"interface %d %s: %w",
					link.Attrs().Index,
					direction,
					errAttachedProgramDiff,
				)
			}

			return nil
		}
	}

	return fmt.Errorf("interface %d %s: %w", link.Attrs().Index, direction, errAttachmentAbsent)
}

type qdiscOps struct {
	list func(netlink.Link) ([]netlink.Qdisc, error)
	del  func(netlink.Qdisc) error
	add  func(netlink.Qdisc) error
}

func hasClsactQdisc(qdiscs []netlink.Qdisc) bool {
	for _, qdisc := range qdiscs {
		if qdisc.Type() == clsactQdiscType {
			return true
		}
	}

	return false
}

func ensureClsact(link netlink.Link) error {
	ops := qdiscOps{
		list: netlink.QdiscList,
		del:  netlink.QdiscDel,
		add:  netlink.QdiscAdd,
	}

	return ensureClsactWith(link, ops)
}

func ensureClsactWith(link netlink.Link, ops qdiscOps) error {
	qdiscs, err := ops.list(link)
	if err != nil {
		slog.Error(
			"NPTv6 queue disciplines could not be read",
			"interface",
			link.Attrs().Index,
			"err",
			err,
		)

		return fmt.Errorf("list queue disciplines: %w", err)
	}

	if hasClsactQdisc(qdiscs) {
		return nil
	}

	for _, qdisc := range qdiscs {
		if qdisc.Type() != ingressQdiscType {
			continue
		}

		if err := ops.del(qdisc); err != nil && !errors.Is(err, unix.ENOENT) {
			slog.Error(
				"NPTv6 ingress queue discipline could not be removed",
				"interface",
				link.Attrs().Index,
				"err",
				err,
			)

			return fmt.Errorf("delete ingress queue discipline: %w", err)
		}
	}

	qdiscAttrs := netlink.QdiscAttrs{
		LinkIndex: link.Attrs().Index,
		Handle:    netlink.MakeHandle(clsactMajorHandle, 0),
		Parent:    netlink.HANDLE_CLSACT,
	}
	if err := ops.add(&netlink.Clsact{QdiscAttrs: qdiscAttrs}); err != nil {
		if errors.Is(err, unix.EEXIST) {
			current, listErr := ops.list(link)
			if listErr == nil && hasClsactQdisc(current) {
				return nil
			}
		}

		slog.Error(
			"NPTv6 queue discipline could not be added",
			"interface",
			link.Attrs().Index,
			"err",
			err,
		)

		return fmt.Errorf("add clsact queue discipline: %w", err)
	}

	return nil
}

func removeFilters(link netlink.Link) error {
	var failures []error

	for _, direction := range []Direction{Ingress, Egress} {
		filters, err := netlink.FilterList(link, filterParent(direction))
		if err != nil {
			slog.Error(
				"NPTv6 filter removal could not list filters",
				"interface",
				link.Attrs().Index,
				"direction",
				direction,
				"err",
				err,
			)
			failures = append(failures, err)

			continue
		}

		for _, filter := range filters {
			if ownedFilter(filter, direction) {
				if err := netlink.FilterDel(filter); err != nil {
					slog.Error(
						"NPTv6 filter could not be removed",
						"interface",
						link.Attrs().Index,
						"direction",
						direction,
						"err",
						err,
					)
					failures = append(failures, err)
				}
			}
		}
	}

	return errors.Join(failures...)
}

type preparedPolicy struct {
	link  netlink.Link
	key   uint32
	value nptPolicy
}

func interfaceKey(index int) (uint32, error) {
	if index < 1 || index > math.MaxInt32 {
		slog.Warn("npt: invalid interface index", "index", index)

		return 0, fmt.Errorf("interface index %d: %w", index, errInvalidIfIndex)
	}

	return uint32(index), nil
}

func preparePolicies(policies []InterfacePolicy) (map[int]preparedPolicy, error) {
	desired := make(map[int]preparedPolicy, len(policies))

	seen := make(map[int]struct{}, len(policies))
	for _, policy := range policies {
		if _, duplicate := seen[policy.IfIndex]; duplicate {
			return nil, fmt.Errorf("interface %d: %w", policy.IfIndex, errDuplicateInterface)
		}

		seen[policy.IfIndex] = struct{}{}
		key, err := interfaceKey(policy.IfIndex)
		if err != nil {
			return nil, err
		}

		link, err := netlink.LinkByIndex(policy.IfIndex)
		if err != nil {
			slog.Error(
				"NPTv6 reconciliation could not read interface",
				"interface",
				policy.IfIndex,
				"err",
				err,
			)

			return nil, fmt.Errorf("read interface %d: %w", policy.IfIndex, err)
		}

		value, err := policyValue(policy, link)
		if err != nil {
			return nil, err
		}

		if len(policy.Pairs) != 0 {
			desired[policy.IfIndex] = preparedPolicy{link: link, key: key, value: value}
		}
	}

	return desired, nil
}

// Reconcile installs active NPTv6 policies and removes stale attachments only
// when every active policy succeeds.
//
// It prepares desired policy entries under the translator lock, updates the
// BPF map and filters, and returns the resulting attachment states.
//
// Example:
//
//	Input:  active policy slice for enwebpass0 with one /56 prefix pair
//	Output: BPF map updated, filters attached, and stale entries removed
func (translator *Translator) Reconcile(policies []InterfacePolicy) ([]AttachmentState, error) {
	translator.mu.Lock()
	defer translator.mu.Unlock()
	if translator.closed {
		return nil, errTranslatorClosed
	}

	desired, err := preparePolicies(policies)
	if err != nil {
		return nil, err
	}

	var states []AttachmentState
	var failures []error

	for _, policy := range policies {
		prepared, active := desired[policy.IfIndex]
		if !active {
			continue
		}

		attachments, err := translator.reconcileInterface(prepared)
		states = append(states, attachments...)
		if err != nil {
			failures = append(failures, err)
		}
	}

	if len(failures) != 0 {
		err := errors.Join(failures...)
		slog.Error(
			"NPTv6 reconciliation retained stale attachments after active policies failed",
			"failed_interfaces",
			len(failures),
			"err",
			err,
		)

		return states, err
	}

	if err := translator.removeStalePolicies(desired); err != nil {
		return states, err
	}

	translator.replacePins()

	return states, nil
}

// Close releases descriptors for the current and previous pinned objects.
//
// Controller shutdown calls Close to free open file descriptors for loaded
// BPF programs and maps. Installed traffic-control filters remain active
// because the kernel retains their programs and maps.
//
// Example:
//
//	Stopping mwan-daemon calls Close on the NPTv6 translator, releasing
//	map descriptors while active filters continue translating packets on
//	enwan0.
func (translator *Translator) Close() error {
	translator.mu.Lock()
	defer translator.mu.Unlock()
	if translator.closed {
		return nil
	}

	translator.closed = true
	err := errors.Join(translator.objects.Close(), translator.closePrevious())
	if err != nil {
		slog.Warn("NPTv6 translator could not close all descriptors", "err", err)
	}

	return err
}

func (translator *Translator) reconcileInterface(policy preparedPolicy) ([]AttachmentState, error) {
	updateErr := ensureClsact(policy.link)
	if updateErr == nil {
		updateErr = translator.objects.Policies.Update(policy.key, policy.value, ebpf.UpdateAny)
	}

	if updateErr == nil {
		var actual nptPolicy
		updateErr = translator.objects.Policies.Lookup(policy.key, &actual)
		if updateErr == nil && actual != policy.value {
			updateErr = fmt.Errorf(
				"interface %d: %w",
				policy.link.Attrs().Index,
				errPolicyMapDiffers,
			)
		}
	}

	states := make([]AttachmentState, 0, attachmentDirections)
	var failures []error

	for _, direction := range []Direction{Ingress, Egress} {
		program := translator.objects.NptIngress
		if direction == Egress {
			program = translator.objects.NptEgress
		}

		state := AttachmentState{
			IfIndex:   policy.link.Attrs().Index,
			Direction: direction,
			Ready:     false,
			Reason:    "",
		}
		err := updateErr
		if err == nil {
			err = installFilter(policy.link, direction, program, translator.objects.Policies)
		}

		if err == nil {
			err = readFilter(policy.link, direction, program)
		}

		if err == nil {
			var actual nptPolicy
			err = translator.objects.Policies.Lookup(policy.key, &actual)
			if err == nil && actual != policy.value {
				err = fmt.Errorf("interface %d: %w", state.IfIndex, errPolicyMapDiffers)
			}
		}

		if err != nil {
			state.Reason = err.Error()
			slog.Error(
				"NPTv6 attachment did not match desired state",
				"interface",
				state.IfIndex,
				"direction",
				direction,
				"err",
				err,
			)
			failures = append(
				failures,
				fmt.Errorf("interface %d %s: %w", state.IfIndex, direction, err),
			)
		} else {
			state.Ready = true
		}

		states = append(states, state)
	}

	return states, errors.Join(failures...)
}

func (translator *Translator) removeStalePolicies(desired map[int]preparedPolicy) error {
	allLinks, err := netif.LinkList()
	if err != nil {
		slog.Error("NPTv6 stale policy cleanup could not list interfaces", "err", err)

		return fmt.Errorf("list interfaces for stale policy cleanup: %w", err)
	}

	var failures []error

	for _, link := range allLinks {
		if _, exists := desired[link.Attrs().Index]; exists {
			continue
		}

		if err := removeFilters(link); err != nil {
			slog.Error(
				"NPTv6 reconciliation could not remove stale attachments",
				"interface",
				link.Attrs().Index,
				"err",
				err,
			)
			failures = append(
				failures,
				fmt.Errorf("remove interface %d NPTv6: %w", link.Attrs().Index, err),
			)
		}
	}

	if err := translator.removeStaleMapEntries(desired); err != nil {
		failures = append(failures, err)
	}

	return errors.Join(failures...)
}

func (translator *Translator) removeStaleMapEntries(desired map[int]preparedPolicy) error {
	err := translator.deleteStaleMapEntries(desired)
	if err != nil {
		slog.Error("NPTv6 stale policy removal failed", "err", err)
	}

	return err
}

func (translator *Translator) deleteStaleMapEntries(desired map[int]preparedPolicy) error {
	iterator := translator.objects.Policies.Iterate()
	var key uint32
	var value nptPolicy
	var obsolete []uint32

	for iterator.Next(&key, &value) {
		if _, configured := desired[int(key)]; !configured {
			obsolete = append(obsolete, key)
		}
	}

	if err := iterator.Err(); err != nil {
		slog.Warn("npt: iterate policy keys for removal failed", "err", err)

		return fmt.Errorf("inspect NPTv6 policy keys for removal: %w", err)
	}

	for _, key := range obsolete {
		if err := translator.objects.Policies.Delete(key); err != nil &&
			!errors.Is(err, ebpf.ErrKeyNotExist) {
			slog.Warn("npt: delete obsolete policy failed", "policy", key, "err", err)

			return fmt.Errorf("delete obsolete NPTv6 policy %d: %w", key, err)
		}

		err := translator.objects.Policies.Lookup(key, &value)
		if err == nil {
			slog.Warn("npt: obsolete policy remains after delete", "policy", key)

			return fmt.Errorf("policy %d: %w", key, errObsoletePolicyRemains)
		}

		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			slog.Warn("npt: verify obsolete policy removal failed", "policy", key, "err", err)

			return fmt.Errorf("verify obsolete NPTv6 policy %d removal: %w", key, err)
		}
	}

	return nil
}
