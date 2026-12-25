package steering

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
)

// exprIndex returns the index of the first expression in exprs matching pred,
// or -1 if none matches. Used to assert relative expression order rather than
// mere presence.
func exprIndex(exprs []expr.Any, pred func(expr.Any) bool) int {
	for i, e := range exprs {
		if pred(e) {
			return i
		}
	}

	return -1
}

func isMarkZeroGuard(e expr.Any) bool {
	m, ok := e.(*expr.Meta)

	return ok && m.Key == expr.MetaKeyMARK && !m.SourceRegister
}

func isCtStateGuard(e expr.Any) bool {
	c, ok := e.(*expr.Ct)

	return ok && c.Key == expr.CtKeySTATE
}

func isGenerator(e expr.Any) bool {
	switch e.(type) {
	case *expr.Numgen, *expr.Hash:
		return true
	default:
		return false
	}
}

func isLookup(e expr.Any) bool {
	_, ok := e.(*expr.Lookup)

	return ok
}

func isMarkWrite(e expr.Any) bool {
	m, ok := e.(*expr.Meta)

	return ok && m.Key == expr.MetaKeyMARK && m.SourceRegister
}

// fakeConn captures the batch the applier builds so tests can assert on the
// table and chain creation, the flush-then-add ordering, the rules, and the
// single-transaction guarantee without a kernel netlink socket.
type fakeConn struct {
	ops        []string
	rules      []*nftables.Rule
	sets       []*nftables.Set
	elements   [][]nftables.SetElement
	flushCount int
	flushErr   error
}

func (f *fakeConn) AddTable(t *nftables.Table) *nftables.Table {
	f.ops = append(f.ops, "addtable:"+t.Name)

	return t
}

func (f *fakeConn) AddChain(c *nftables.Chain) *nftables.Chain {
	f.ops = append(f.ops, "addchain:"+c.Name)

	return c
}

func (f *fakeConn) DelChain(c *nftables.Chain) {
	f.ops = append(f.ops, "delchain:"+c.Name)
}

func (f *fakeConn) ListChainsOfTableFamily(nftables.TableFamily) ([]*nftables.Chain, error) {
	return nil, nil
}

func (f *fakeConn) FlushChain(c *nftables.Chain) {
	f.ops = append(f.ops, "flushchain:"+c.Name)
}

func (f *fakeConn) AddSet(s *nftables.Set, vals []nftables.SetElement) error {
	f.ops = append(f.ops, "addset")
	// The real connection allocates the id and the name here, which the rule
	// then references, so the fake does the same.
	s.ID = uint32(len(f.sets) + 1)
	s.Name = "__map%d"
	f.sets = append(f.sets, s)
	f.elements = append(f.elements, vals)

	return nil
}

func (f *fakeConn) AddRule(r *nftables.Rule) *nftables.Rule {
	f.ops = append(f.ops, "addrule:"+r.Chain.Name)
	f.rules = append(f.rules, r)

	return r
}

func (f *fakeConn) Flush() error {
	f.flushCount++
	f.ops = append(f.ops, "flush")

	return f.flushErr
}

func newFakeApplier() (*fakeConn, *nftApplier) {
	fake := &fakeConn{
		ops:        nil,
		rules:      nil,
		sets:       nil,
		elements:   nil,
		flushCount: 0,
		flushErr:   nil,
	}

	return fake, &nftApplier{newConn: func() (nftConn, error) { return fake, nil }}
}

func spreadRulesForTest(mode hashMode) []steerRule {
	return buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
		Mode:     mode,
		AssignV4: balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
		AssignV6: balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
	})
}

// TestApplierCreatesOwnsAndCommitsInOneTransaction is the traffic-safety
// property: one reconcile creates the table and the chain, empties the chain,
// refills it, and commits everything with exactly one Flush.
func TestApplierCreatesOwnsAndCommitsInOneTransaction(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeRandom),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	if fake.flushCount != 1 {
		t.Fatalf("Flush called %d times, want exactly 1", fake.flushCount)
	}

	wantOps := []string{
		"addtable:mwan_steer",
		"addchain:prerouting",
		"addchain:forward",
		"flushchain:prerouting",
		"flushchain:forward",
		"addset",
		"addrule:prerouting",
		"addset",
		"addrule:prerouting",
		"flush",
	}
	if len(fake.ops) != len(wantOps) {
		t.Fatalf(
			"op sequence length = %d, want %d\ngot:  %v\nwant: %v",
			len(fake.ops),
			len(wantOps),
			fake.ops,
			wantOps,
		)
	}

	for i := range wantOps {
		if fake.ops[i] != wantOps[i] {
			t.Fatalf("op[%d] = %q, want %q\nfull: %v", i, fake.ops[i], wantOps[i], fake.ops)
		}
	}
}

func TestApplierChainPlacement(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeRandom),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	chain := fake.rules[0].Chain
	if chain.Table.Family != nftables.TableFamilyINet || chain.Table.Name != "mwan_steer" {
		t.Fatalf("table = %v %q, want inet mwan_steer", chain.Table.Family, chain.Table.Name)
	}

	if chain.Type != nftables.ChainTypeFilter {
		t.Fatalf("chain type = %q, want filter", chain.Type)
	}

	if chain.Hooknum == nil || *chain.Hooknum != *nftables.ChainHookPrerouting {
		t.Fatalf("chain hook = %v, want prerouting", chain.Hooknum)
	}

	if chain.Priority == nil || *chain.Priority != -99 {
		t.Fatalf("chain priority = %v, want -99", chain.Priority)
	}

	if chain.Policy == nil || *chain.Policy != nftables.ChainPolicyAccept {
		t.Fatalf("chain policy = %v, want accept", chain.Policy)
	}
}

// TestApplierSpreadRuleShape asserts one spread rule carries, in order, the
// incoming-link match, the family match, the source match, the mark-zero guard,
// the new-flow guard, the generator, the map lookup, and the mark write.
func TestApplierSpreadRuleShape(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeRandom),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	var (
		numgen *expr.Numgen
		lookup *expr.Lookup
	)

	markWrites := 0

	for _, e := range fake.rules[0].Exprs {
		switch v := e.(type) {
		case *expr.Numgen:
			numgen = v
		case *expr.Lookup:
			lookup = v
		case *expr.Meta:
			if v.Key == expr.MetaKeyMARK && v.SourceRegister {
				markWrites++
			}
		}
	}

	if numgen == nil {
		t.Fatal("spread rule carries no generator")
	}

	if numgen.Type != unix.NFT_NG_RANDOM {
		t.Fatalf("generator type = %d, want random", numgen.Type)
	}

	if numgen.Modulus != 2 {
		t.Fatalf("generator modulus = %d, want 2", numgen.Modulus)
	}

	if lookup == nil || !lookup.IsDestRegSet {
		t.Fatalf("spread rule carries no map lookup writing a register: %#v", lookup)
	}

	if lookup.SetID != fake.sets[0].ID || lookup.SetName != fake.sets[0].Name {
		t.Fatalf(
			"lookup names set %q/%d, want %q/%d",
			lookup.SetName,
			lookup.SetID,
			fake.sets[0].Name,
			fake.sets[0].ID,
		)
	}

	if markWrites != 1 {
		t.Fatalf("mark writes = %d, want exactly 1", markWrites)
	}

	// The map is the slot-to-mark table, keyed in the kernel's own byte order
	// because both the generated slot and the mark are host-order words.
	wantElements := []nftables.SetElement{
		{Key: binaryutil.NativeEndian.PutUint32(0), Val: binaryutil.NativeEndian.PutUint32(1)},
		{Key: binaryutil.NativeEndian.PutUint32(1), Val: binaryutil.NativeEndian.PutUint32(2)},
	}

	got := fake.elements[0]
	if len(got) != len(wantElements) {
		t.Fatalf("map has %d elements, want %d", len(got), len(wantElements))
	}

	for i := range wantElements {
		if !bytes.Equal(got[i].Key, wantElements[i].Key) ||
			!bytes.Equal(got[i].Val, wantElements[i].Val) {
			t.Fatalf(
				"map element %d = %v -> %v, want %v -> %v",
				i,
				got[i].Key,
				got[i].Val,
				wantElements[i].Key,
				wantElements[i].Val,
			)
		}
	}

	if !fake.sets[0].IsMap || !fake.sets[0].Anonymous || !fake.sets[0].Constant {
		t.Fatalf(
			"set flags = map:%v anonymous:%v constant:%v, want all true",
			fake.sets[0].IsMap,
			fake.sets[0].Anonymous,
			fake.sets[0].Constant,
		)
	}

	// Position, not just presence: the mark-zero guard and the new-flow guard
	// must run before the generator draws a slot, which must run before the
	// map lookup resolves it to a mark, which must run before the mark write
	// commits it. A rule that writes the mark and only then checks it against
	// zero always sees its own just-written value on every later packet, so a
	// reordering here silently stops the balancer from ever assigning a
	// provider.
	exprs := fake.rules[0].Exprs
	markZeroIndex := exprIndex(exprs, isMarkZeroGuard)
	ctStateIndex := exprIndex(exprs, isCtStateGuard)
	generatorIndex := exprIndex(exprs, isGenerator)
	lookupIndex := exprIndex(exprs, isLookup)

	markWriteIndex := exprIndex(exprs, isMarkWrite)
	if markZeroIndex < 0 || ctStateIndex < 0 || generatorIndex < 0 || lookupIndex < 0 ||
		markWriteIndex < 0 {
		t.Fatalf(
			"one or more expressions missing: markZero=%d ctState=%d generator=%d lookup=%d markWrite=%d",
			markZeroIndex,
			ctStateIndex,
			generatorIndex,
			lookupIndex,
			markWriteIndex,
		)
	}

	if !(markZeroIndex < ctStateIndex && ctStateIndex < generatorIndex &&
		generatorIndex < lookupIndex && lookupIndex < markWriteIndex) {
		t.Fatalf(
			"expression order wrong: markZero=%d ctState=%d generator=%d lookup=%d markWrite=%d, want strictly increasing",
			markZeroIndex,
			ctStateIndex,
			generatorIndex,
			lookupIndex,
			markWriteIndex,
		)
	}
}

// TestApplierGuardsEverySpreadRule pins the two guards on every rule: the mark
// must still be zero, which is what preserves the control-plane pins the
// ruleset file sets earlier in the pass, and the flow must be new, which is
// what keeps an established flow on the provider it already has.
func TestApplierGuardsEverySpreadRule(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeRandom),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	for index, rule := range fake.rules {
		sawMarkRead, sawCtState, sawCtMask := false, false, false

		for _, e := range rule.Exprs {
			switch v := e.(type) {
			case *expr.Meta:
				if v.Key == expr.MetaKeyMARK && !v.SourceRegister {
					sawMarkRead = true
				}
			case *expr.Ct:
				if v.Key == expr.CtKeySTATE {
					sawCtState = true
				}
			case *expr.Bitwise:
				if bytes.Equal(v.Mask, binaryutil.NativeEndian.PutUint32(0x08)) {
					sawCtMask = true
				}
			}
		}

		if !sawMarkRead || !sawCtState || !sawCtMask {
			t.Fatalf(
				"rule %d missing a guard: mark=%v ct=%v mask=%v",
				index,
				sawMarkRead,
				sawCtState,
				sawCtMask,
			)
		}

		// Position, not just presence: the mark-zero guard must run before the
		// new-flow guard, which must run before the balancer's own
		// generator/lookup/mark-write sequence, or a rule that already wrote a
		// mark could still be read as "unmarked" by a guard evaluated too late.
		markZeroIndex := exprIndex(rule.Exprs, isMarkZeroGuard)
		ctStateIndex := exprIndex(rule.Exprs, isCtStateGuard)
		generatorIndex := exprIndex(rule.Exprs, isGenerator)
		if !(markZeroIndex >= 0 && markZeroIndex < ctStateIndex && ctStateIndex < generatorIndex) {
			t.Fatalf(
				"rule %d guard order wrong: markZero=%d ctState=%d generator=%d, want strictly increasing",
				index,
				markZeroIndex,
				ctStateIndex,
				generatorIndex,
			)
		}
	}
}

// TestApplierSingleMemberSetsTheMarkOutright asserts that one carrying provider
// produces an immediate mark with no generator and no map, which is what the
// gateway runs while only one provider is healthy.
func TestApplierSingleMemberSetsTheMarkOutright(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()

	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
		Mode:     hashModeRandom,
		AssignV4: balancer{Mark: 3, Modulus: 0, Slots: nil},
		AssignV6: balancer{Mark: 3, Modulus: 0, Slots: nil},
	})
	if err := app.Apply(context.Background(), slog.Default(), rules); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	if len(fake.sets) != 0 {
		t.Fatalf("added %d maps for a single provider, want 0", len(fake.sets))
	}

	var immediate *expr.Immediate

	for _, e := range fake.rules[0].Exprs {
		if value, isImmediate := e.(*expr.Immediate); isImmediate {
			immediate = value
		}

		if _, isNumgen := e.(*expr.Numgen); isNumgen {
			t.Fatal("single-provider rule carries a generator")
		}
	}

	if immediate == nil {
		t.Fatal("single-provider rule carries no immediate mark")
	}

	if !bytes.Equal(immediate.Data, binaryutil.NativeEndian.PutUint32(3)) {
		t.Fatalf("immediate mark = %v, want 3", immediate.Data)
	}
}

// TestApplierSourceHashUsesJenkinsOverTheSourceAddress asserts the source mode
// derives the slot from the source address with the daemon's own seed, so one
// source keeps landing on one provider across reconciles.
func TestApplierSourceHashUsesJenkinsOverTheSourceAddress(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeSource),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	var hash *expr.Hash

	for _, e := range fake.rules[0].Exprs {
		if value, isHash := e.(*expr.Hash); isHash {
			hash = value
		}

		if _, isNumgen := e.(*expr.Numgen); isNumgen {
			t.Fatal("source mode carries a random generator")
		}
	}

	if hash == nil {
		t.Fatal("source mode carries no hash")
	}

	if hash.Type != expr.HashTypeJenkins {
		t.Fatalf("hash type = %d, want jenkins", hash.Type)
	}

	// The first rule matches the internal IPv4 network, so the hash reads the
	// four-byte IPv4 source address only.
	if hash.Length != 4 {
		t.Fatalf("hash length = %d, want 4 (IPv4 source only)", hash.Length)
	}

	if hash.Modulus != 2 {
		t.Fatalf("hash modulus = %d, want 2", hash.Modulus)
	}

	if hash.Seed == 0 {
		t.Fatal("hash seed is zero; the binding omits the attribute and the kernel picks its own")
	}

	if hash.SourceRegister != unix.NFT_REG32_00 {
		t.Fatalf("hash source register = %d, want NFT_REG32_00", hash.SourceRegister)
	}
}

// TestApplierSourceDestinationHashReadsBothAddresses asserts the concatenated
// mode loads the destination directly after the source in the 32-bit register
// file and hashes both together.
func TestApplierSourceDestinationHashReadsBothAddresses(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(
		context.Background(),
		slog.Default(),
		spreadRulesForTest(hashModeSourceDestination),
	); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	// The third rule matches the internal IPv6 prefix, so both addresses are
	// sixteen bytes and the destination sits four 32-bit slots along.
	var hash *expr.Hash
	daddrLoads := 0

	for _, e := range fake.rules[1].Exprs {
		switch value := e.(type) {
		case *expr.Hash:
			hash = value
		case *expr.Payload:
			if value.Offset == 24 && value.DestRegister == unix.NFT_REG32_04 {
				daddrLoads++
			}
		}
	}

	if hash == nil {
		t.Fatal("source-destination mode carries no hash")
	}

	if daddrLoads != 1 {
		t.Fatalf("destination loads = %d, want 1", daddrLoads)
	}

	if hash.Length != 32 {
		t.Fatalf("hash length = %d, want 32 (both IPv6 addresses)", hash.Length)
	}
}

// TestApplierEmptyStillCreatesAndCommits confirms a pass with no healthy
// provider still creates the table and the chain and commits an empty chain, so
// the previous split is removed rather than left behind.
func TestApplierEmptyStillCreatesAndCommits(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	if err := app.Apply(context.Background(), slog.Default(), nil); err != nil {
		t.Fatalf("Apply returned error: %v", err)
	}

	if fake.flushCount != 1 {
		t.Fatalf("Flush called %d times, want 1", fake.flushCount)
	}

	if len(fake.rules) != 0 {
		t.Fatalf("added %d rules, want 0", len(fake.rules))
	}

	want := []string{
		"addtable:mwan_steer",
		"addchain:prerouting",
		"addchain:forward",
		"flushchain:prerouting",
		"flushchain:forward",
		"flush",
	}
	if len(fake.ops) != len(want) {
		t.Fatalf("ops = %v, want %v", fake.ops, want)
	}
}

// TestApplierPropagatesFlushError asserts a failed commit surfaces to the
// caller, so a rejected or partial netlink batch is never mistaken for a
// successful reconcile.
func TestApplierPropagatesFlushError(t *testing.T) {
	t.Parallel()

	fake, app := newFakeApplier()
	fake.flushErr = errors.New("netlink flush rejected")
	err := app.Apply(context.Background(), slog.Default(), spreadRulesForTest(hashModeRandom))
	if err == nil {
		t.Fatal("Apply returned nil error, want the wrapped flush error")
	}

	if !errors.Is(err, fake.flushErr) {
		t.Fatalf("Apply error = %v, want it to wrap %v", err, fake.flushErr)
	}
}

// _ is a compile-time guard that *nftables.Conn satisfies nftConn, so the
// production applier can pass a real connection through the same seam.
var _ nftConn = (*nftables.Conn)(nil)

func TestNftEventWipesSteering(t *testing.T) {
	t.Parallel()

	steerTable := &nftables.Table{Family: nftables.TableFamilyINet, Name: steerTableName}
	otherInetTable := &nftables.Table{Family: nftables.TableFamilyINet, Name: "filter"}
	v6SteerTable := &nftables.Table{Family: nftables.TableFamilyIPv6, Name: steerTableName}

	tests := []struct {
		name  string
		event *nftables.MonitorEvent
		want  bool
	}{
		{
			name: "delete the steering table",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelTable,
				Data: steerTable,
			},
			want: true,
		},
		{
			name: "delete the steering chain",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelChain,
				Data: &nftables.Chain{Name: steerChainName, Table: steerTable},
			},
			want: true,
		},
		{
			// The module's own Apply flushes the chain on every reconcile,
			// which emits rule deletes. Matching them would make each pass
			// request another and spin.
			name: "delete a steering rule is not a wipe",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelRule,
				Data: &nftables.Rule{
					Table: steerTable,
					Chain: &nftables.Chain{Name: steerChainName},
				},
			},
			want: false,
		},
		{
			// Apply creates the table and the chain every pass, so their
			// creation events must not be a wipe signal either.
			name: "create the steering table is not a wipe",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeNewTable,
				Data: steerTable,
			},
			want: false,
		},
		{
			name: "delete a different inet table",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelTable,
				Data: otherInetTable,
			},
			want: false,
		},
		{
			name: "delete a same-named table in another family",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelTable,
				Data: v6SteerTable,
			},
			want: false,
		},
		{name: "nil event", event: nil, want: false},
		{
			name: "delete a chain with no table",
			event: &nftables.MonitorEvent{
				Type: nftables.MonitorEventTypeDelChain,
				Data: &nftables.Chain{},
			},
			want: false,
		},
	}
	for _, test := range tests {
		t.Run(
			test.name,
			func(t *testing.T) {
				t.Parallel()

				if got := controller.NFTEventDeletesTable(
					test.event,
					isSteerTable,
				); got != test.want {
					t.Fatalf("NFTEventDeletesTable = %t, want %t", got, test.want)
				}
			},
		)
	}
}

// membersForTest is three providers in two tiers with equal weights: the shape
// the gateway runs today.
func membersForTest() []Member {
	return []Member{
		{
			WANRef: controller.WANRef{Name: "isp1", Iface: "enwan0.3242"},
			Mark:   1,
			Tier:   0,
			Weight: 1,
		},
		{
			WANRef: controller.WANRef{Name: "webpass", Iface: "enwebpass0"},
			Mark:   2,
			Tier:   0,
			Weight: 1,
		},
		{
			WANRef: controller.WANRef{Name: "monkeybrains", Iface: "enmbrains0"},
			Mark:   3,
			Tier:   1,
			Weight: 1,
		},
	}
}

func TestBalancerForSpreadsTheActiveTier(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		members []Member
		health  netif.HealthStates
		want    balancer
		wantOK  bool
	}{
		{
			// Two healthy providers in the first tier, one slot each: the
			// half-and-half split the three lines in the ruleset file express.
			name:    "two equal providers in the first tier",
			members: membersForTest(),
			health: netif.HealthStates{
				"isp1":         netif.HealthStateHealthy,
				"webpass":      netif.HealthStateHealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
			wantOK: true,
		},
		{
			// Weight two and weight one: three slots, two of them the heavier
			// provider's mark, assigned in ascending mark order.
			name: "unequal weights take proportional slots",
			members: []Member{
				{
					WANRef: controller.WANRef{Name: "isp1", Iface: "enwan0.3242"},
					Mark:   1,
					Tier:   0,
					Weight: 2,
				},
				{
					WANRef: controller.WANRef{Name: "webpass", Iface: "enwebpass0"},
					Mark:   2,
					Tier:   0,
					Weight: 1,
				},
			},
			health: netif.HealthStates{
				"isp1":    netif.HealthStateHealthy,
				"webpass": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 0, Modulus: 3, Slots: []uint32{1, 1, 2}},
			wantOK: true,
		},
		{
			// One healthy provider takes everything with no generator, whatever
			// its weight: there is nothing to divide.
			name:    "a lone healthy provider in the first tier",
			members: membersForTest(),
			health: netif.HealthStates{
				"isp1":         netif.HealthStateHealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 1, Modulus: 0, Slots: nil},
			wantOK: true,
		},
		{
			// The first tier is out, so the next tier that is not carries. It
			// holds one provider, so its mark is set outright. This is today's
			// Monkeybrains behavior.
			name:    "the fallback tier's lone provider",
			members: membersForTest(),
			health: netif.HealthStates{
				"isp1":         netif.HealthStateUnhealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateHealthy,
			},
			want:   balancer{Mark: 3, Modulus: 0, Slots: nil},
			wantOK: true,
		},
		{
			// Nothing is healthy anywhere, so no mark is assigned at all and
			// the chain is left empty.
			name:    "no healthy provider anywhere",
			members: membersForTest(),
			health: netif.HealthStates{
				"isp1":         netif.HealthStateUnhealthy,
				"webpass":      netif.HealthStateUnhealthy,
				"monkeybrains": netif.HealthStateUnhealthy,
			},
			want:   balancer{Mark: 0, Modulus: 0, Slots: nil},
			wantOK: false,
		},
		{
			// No verdict has been recorded, so every provider reads healthy and
			// the first tier spreads. This is the startup pass.
			name:    "no verdict recorded activates the first tier",
			members: membersForTest(),
			health:  netif.HealthStates{},
			want:    balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}},
			wantOK:  true,
		},
	}
	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got, ok := balancerFor(tc.members, tc.health)
				if ok != tc.wantOK {
					t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
				}

				if !ok {
					return
				}

				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("balancer mismatch\ngot:  %#v\nwant: %#v", got, tc.want)
				}
			},
		)
	}
}

func TestBuildRulesCoversBothFamilies(t *testing.T) {
	t.Parallel()

	assign := balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}}
	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []netip.Prefix{netip.MustParsePrefix("10.250.250.0/29")},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
		Mode:     hashModeRandom,
		AssignV4: assign,
		AssignV6: assign,
	})

	want := []steerRule{
		{
			IifName: "enmwanbr0",
			Source:  netip.MustParsePrefix("10.250.250.0/29"),
			Mode:    hashModeRandom,
			Assign:  assign,
		},
		{
			IifName: "enmwanbr0",
			Source:  netip.MustParsePrefix("3d06:bad:b01::/60"),
			Mode:    hashModeRandom,
			Assign:  assign,
		},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules mismatch\ngot:  %#v\nwant: %#v", rules, want)
	}
}

func TestIPv6AssignmentsUseWANPrefixesAndInternalRoutes(t *testing.T) {
	t.Parallel()

	const (
		lan0 = "lan0"
		lan1 = "lan1"
	)
	wanA := netip.MustParsePrefix("fd00:1::/48")
	wanB := netip.MustParsePrefix("fd00:2::/48")
	connected := netip.MustParsePrefix("2001:db8:10::/64")
	downstream := netip.MustParsePrefix("2001:db8:c::/64")
	members := membersForTest()
	members[0].TranslationV6 = &config.IPv6Translation{
		NPT: &config.NPTv6Translation{InternalPrefix: wanA},
	}
	members[1].TranslationV6 = &config.IPv6Translation{
		NPT: &config.NPTv6Translation{InternalPrefix: wanB},
	}

	rules := buildRules(ruleInput{
		InternalInterfaces: []string{lan0, lan1},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			wanA:       {Dev: lan0},
			connected:  {Dev: lan0},
			downstream: {Dev: lan1, Via: "fe80::2"},
		},
		Mode:     hashModeRandom,
		AssignV6: balancer{Mark: members[0].Mark},
		Members:  members,
	})
	assignments := make(map[netip.Prefix][]string)

	for _, rule := range rules {
		if rule.DropIface == "" && rule.MatchMark == 0 && rule.Source.Addr().Is6() {
			assignments[rule.Source] = append(assignments[rule.Source], rule.IifName)
		}
	}

	want := map[netip.Prefix][]string{
		wanA:       {lan0, lan1},
		wanB:       {lan0, lan1},
		connected:  {lan0},
		downstream: {lan1},
	}
	if !reflect.DeepEqual(assignments, want) {
		t.Fatalf("IPv6 assignment interfaces = %v, want %v", assignments, want)
	}
}

func TestIPv6AssignmentsCoverInternalMultipathInterfaces(t *testing.T) {
	t.Parallel()

	source := netip.MustParsePrefix("2001:db8:c::/64")
	rules := buildRules(ruleInput{
		InternalInterfaces: []string{"lan0", "lan1", "lan2"},
		InternalRoutesV6: map[netip.Prefix]netif.CurrentRoute{
			source: {
				Dev: "lan0",
				NextHops: []netif.RouteNextHop{
					{Dev: "lan0", Via: "fe80::1"},
					{Dev: "lan1", Via: "fe80::2"},
					{Dev: "wan0", Via: "fe80::3"},
				},
			},
		},
		Mode:     hashModeRandom,
		AssignV6: balancer{Mark: 1},
	})
	var interfaces []string

	for _, rule := range rules {
		if rule.DropIface == "" && rule.Source == source {
			interfaces = append(interfaces, rule.IifName)
		}
	}

	want := []string{"lan0", "lan1"}
	if !reflect.DeepEqual(interfaces, want) {
		t.Fatalf("IPv6 assignment interfaces = %v, want %v", interfaces, want)
	}
}
