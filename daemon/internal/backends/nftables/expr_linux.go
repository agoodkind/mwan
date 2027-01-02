//go:build linux

package nftables

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/firewall"
)

const (
	familyINet      = "inet"
	familyIPv4Table = "ip"
	familyIPv6Table = "ip6"

	hookInput       = "input"
	hookForward     = "forward"
	hookOutput      = "output"
	hookPrerouting  = "prerouting"
	hookPostrouting = "postrouting"

	policyAccept = "accept"
	policyDrop   = "drop"

	protocolTCP    = "tcp"
	protocolUDP    = "udp"
	protocolICMP   = "icmp"
	protocolICMPv6 = "icmpv6"

	stateNew         = "new"
	stateEstablished = "established"
	maxDSCP          = 63

	ifNameLen = 16

	ipv4DSCPOffset  = 1
	ipv4SaddrOffset = 12
	ipv4DaddrOffset = 16
	ipv4AddrLen     = 4
	ipv4DSCPMask    = 0xfc
	ipv4DSCPShift   = 2

	ipv6TrafficClassOffset = 0
	ipv6TrafficClassLen    = 2
	ipv6NexthdrOffset      = 6
	ipv6SaddrOffset        = 8
	ipv6DaddrOffset        = 24
	ipv6AddrLen            = 16
	ipv6DSCPMask           = 0x0fc0
	ipv6DSCPShift          = 6

	transportSportOffset = 0
	transportDportOffset = 2
	transportPortLen     = 2

	ctStateLen         = 4
	ctStateEstablished = 0x02
	ctStateRelated     = 0x04
	ctStateNew         = 0x08

	wordLen           = 4
	defaultLimitBurst = 5

	protocolNumICMP   = unix.IPPROTO_ICMP
	protocolNumICMPv6 = unix.IPPROTO_ICMPV6
	protocolNumTCP    = unix.IPPROTO_TCP
	protocolNumUDP    = unix.IPPROTO_UDP
	protocolNumGRE    = unix.IPPROTO_GRE
	protocolNumIPIP   = unix.IPPROTO_IPIP
	protocolNumIPv6   = unix.IPPROTO_IPV6

	anonSetPrefix = "__anon_"
)

type nftStatement string

const (
	stmtIIfName    nftStatement = "iifname"
	stmtOIfName    nftStatement = "oifname"
	stmtMeta       nftStatement = "meta"
	stmtIP         nftStatement = familyIPv4Table
	stmtIP6        nftStatement = familyIPv6Table
	stmtTCP        nftStatement = protocolTCP
	stmtUDP        nftStatement = protocolUDP
	stmtCT         nftStatement = "ct"
	stmtLimit      nftStatement = "limit"
	stmtLog        nftStatement = "log"
	stmtDNAT       nftStatement = "dnat"
	stmtSNAT       nftStatement = "snat"
	stmtMasquerade nftStatement = "masquerade"
	stmtAccept     nftStatement = policyAccept
	stmtDrop       nftStatement = policyDrop
	stmtReturn     nftStatement = "return"
)

type nftMetaField string

const (
	metaNFProto  nftMetaField = "nfproto"
	metaL4Proto  nftMetaField = "l4proto"
	metaPriority nftMetaField = "priority"
	metaMark     nftMetaField = "mark"
)

type nftIPField string

const (
	ipFieldProtocol nftIPField = "protocol"
	ipFieldNexthdr  nftIPField = "nexthdr"
	ipFieldSaddr    nftIPField = "saddr"
	ipFieldDaddr    nftIPField = "daddr"
	ipFieldDSCP     nftIPField = "dscp"
)

type nftCTField string

const (
	ctFieldState nftCTField = "state"
	ctFieldMark  nftCTField = "mark"
)

type nftProtoName string

const (
	protoNameICMP       nftProtoName = protocolICMP
	protoNameICMPv6     nftProtoName = protocolICMPv6
	protoNameICMPv6Alt  nftProtoName = "ipv6-icmp"
	protoNameTCP        nftProtoName = protocolTCP
	protoNameUDP        nftProtoName = protocolUDP
	protoNameGRE        nftProtoName = "gre"
	protoNameIPIP       nftProtoName = "ipip"
	protoNameIPv6InIPv4 nftProtoName = firewall.ProtocolIPv6InIPv4
	protoNameIPv6Alt    nftProtoName = "ipv6"
)

type nftCmpOperator string

const (
	cmpOpEqual    nftCmpOperator = "=="
	cmpOpNotEqual nftCmpOperator = "!="
)

var (
	errInvalidRuleExpression = errors.New("invalid firewall rule expression")
	errUnsupportedToken      = errors.New("unsupported firewall rule token")
	errUnexpectedEnd         = errors.New("unexpected end of firewall rule expression")
)

type anonSetSpec struct {
	keyType  nftables.SetDatatype
	elements [][]byte
}

type compiledRule struct {
	exprs    []expr.Any
	anonSets map[string]anonSetSpec
}

type ruleCompiler struct {
	tokens   []string
	pos      int
	exprs    []expr.Any
	anonSets map[string]anonSetSpec
}

func compileRule(expression string) (compiledRule, error) {
	tokens, err := tokenizeExpression(expression)
	if err != nil {
		slog.Warn("tokenize firewall rule failed", "expression", expression, "err", err)

		return compiledRule{}, fmt.Errorf("%w %q: %w", errInvalidRuleExpression, expression, err)
	}

	compiler := &ruleCompiler{
		tokens:   tokens,
		pos:      0,
		exprs:    nil,
		anonSets: nil,
	}
	if err := compiler.parseAll(); err != nil {
		slog.Warn("compile firewall rule failed", "expression", expression, "err", err)

		return compiledRule{}, fmt.Errorf("%w %q: %w", errInvalidRuleExpression, expression, err)
	}

	return compiledRule{
		exprs:    compiler.exprs,
		anonSets: compiler.anonSets,
	}, nil
}

func tokenizeExpression(expression string) ([]string, error) {
	var tokens []string
	var current strings.Builder
	inQuote := false
	inBrace := false

	for index := range len(expression) {
		tokenByte := expression[index]
		if inQuote {
			current.WriteByte(tokenByte)
			if tokenByte == '"' {
				inQuote = false
				if !inBrace {
					tokens = append(tokens, current.String())
					current.Reset()
				}
			}

			continue
		}

		if inBrace {
			current.WriteByte(tokenByte)
			switch tokenByte {
			case '"':
				inQuote = true
			case '}':
				inBrace = false
				tokens = append(tokens, current.String())
				current.Reset()
			}

			continue
		}

		switch tokenByte {
		case ' ', '\t', '\n', '\r':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		case '"':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}

			inQuote = true
			current.WriteByte(tokenByte)
		case '{':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}

			inBrace = true
			current.WriteByte(tokenByte)
		default:
			current.WriteByte(tokenByte)
		}
	}

	if inQuote || inBrace {
		return nil, errUnexpectedEnd
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens, nil
}

func (c *ruleCompiler) next() (string, error) {
	if c.pos >= len(c.tokens) {
		return "", errUnexpectedEnd
	}

	token := c.tokens[c.pos]
	c.pos++

	return token, nil
}

func (c *ruleCompiler) expect(want string) error {
	got, err := c.next()
	if err != nil {
		return err
	}

	if got != want {
		slog.Warn("unexpected firewall rule token", "got", got, "want", want)

		return fmt.Errorf("%w: got %q, want %q", errUnsupportedToken, got, want)
	}

	return nil
}

func (c *ruleCompiler) addAnonSet(keyType nftables.SetDatatype, elements [][]byte) string {
	if c.anonSets == nil {
		c.anonSets = make(map[string]anonSetSpec)
	}

	name := anonSetPrefix + strconv.Itoa(len(c.anonSets))
	c.anonSets[name] = anonSetSpec{
		keyType:  keyType,
		elements: elements,
	}

	return name
}

func (c *ruleCompiler) parseAll() error {
	for c.pos < len(c.tokens) {
		token, err := c.next()
		if err != nil {
			return err
		}

		if err := c.parseStatement(nftStatement(token)); err != nil {
			return err
		}
	}

	return nil
}

func (c *ruleCompiler) parseStatement(token nftStatement) error {
	switch token {
	case stmtIIfName:
		return c.parseIfName(expr.MetaKeyIIFNAME)
	case stmtOIfName:
		return c.parseIfName(expr.MetaKeyOIFNAME)
	case stmtMeta:
		return c.parseMeta()
	case stmtIP:
		return c.parseIP(false)
	case stmtIP6:
		return c.parseIP(true)
	case stmtTCP, stmtUDP:
		return c.parsePort()
	case stmtCT:
		return c.parseCT()
	case stmtLimit:
		return c.parseLimit()
	case stmtLog:
		return c.parseLog()
	case stmtDNAT:
		return c.parseNAT(expr.NATTypeDestNAT)
	case stmtSNAT:
		return c.parseNAT(expr.NATTypeSourceNAT)
	case stmtMasquerade:
		c.exprs = append(c.exprs, &expr.Masq{})

		return nil
	case stmtAccept:
		c.exprs = append(c.exprs, &expr.Verdict{Kind: expr.VerdictAccept})

		return nil
	case stmtDrop:
		c.exprs = append(c.exprs, &expr.Verdict{Kind: expr.VerdictDrop})

		return nil
	case stmtReturn:
		c.exprs = append(c.exprs, &expr.Verdict{Kind: expr.VerdictReturn})

		return nil
	default:
		slog.Warn("unsupported firewall rule token", "token", token)

		return fmt.Errorf("%w: %q", errUnsupportedToken, token)
	}
}

func (c *ruleCompiler) parseIfName(key expr.MetaKey) error {
	value, err := c.next()
	if err != nil {
		return err
	}

	c.exprs = append(c.exprs, &expr.Meta{Key: key, Register: 1})
	if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		items, err := parseBraceList(value)
		if err != nil {
			return err
		}

		elements := make([][]byte, 0, len(items))
		for _, item := range items {
			unquoted, err := unquoteIfNeeded(item)
			if err != nil {
				return err
			}

			elements = append(elements, padIfName(unquoted))
		}

		setName := c.addAnonSet(nftables.TypeIFName, elements)
		c.exprs = append(c.exprs, &expr.Lookup{SourceRegister: 1, SetName: setName})

		return nil
	}

	name, err := unquoteIfNeeded(value)
	if err != nil {
		return err
	}

	c.exprs = append(c.exprs, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: padIfName(name)})

	return nil
}

func (c *ruleCompiler) parseMeta() error {
	field, err := c.next()
	if err != nil {
		return err
	}

	switch nftMetaField(field) {
	case metaNFProto:
		return c.parseNFProto()
	case metaL4Proto:
		return c.parseL4Proto()
	case metaPriority:
		return c.parseMetaPriority()
	case metaMark:
		return c.parseMetaMark()
	default:
		slog.Warn("unsupported firewall meta field", "field", field)

		return fmt.Errorf("%w: meta %q", errUnsupportedToken, field)
	}
}

func (c *ruleCompiler) parseNFProto() error {
	name, err := c.next()
	if err != nil {
		return err
	}

	var proto byte
	switch firewall.Family(name) {
	case firewall.IPv4:
		proto = unix.NFPROTO_IPV4
	case firewall.IPv6:
		proto = unix.NFPROTO_IPV6
	default:
		slog.Warn("unsupported firewall nfproto", "nfproto", name)

		return fmt.Errorf("%w: nfproto %q", errUnsupportedToken, name)
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	)

	return nil
}

func (c *ruleCompiler) parseL4Proto() error {
	name, err := c.next()
	if err != nil {
		return err
	}

	proto, err := protocolNumber(name)
	if err != nil {
		return err
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	)

	return nil
}

func (c *ruleCompiler) parseMetaPriority() error {
	if err := c.expect("&"); err != nil {
		return err
	}

	maskToken, err := c.next()
	if err != nil {
		return err
	}

	mask, err := strconv.ParseUint(maskToken, 0, 32)
	if err != nil {
		slog.Warn("unsupported firewall priority mask", "mask", maskToken, "err", err)

		return fmt.Errorf("%w: priority mask %q", errUnsupportedToken, maskToken)
	}

	opToken, err := c.next()
	if err != nil {
		return err
	}

	cmpOp, err := parseCmpOp(opToken)
	if err != nil {
		return err
	}

	valueToken, err := c.next()
	if err != nil {
		return err
	}

	value, err := strconv.ParseUint(valueToken, 0, 32)
	if err != nil {
		slog.Warn("unsupported firewall priority value", "value", valueToken, "err", err)

		return fmt.Errorf("%w: priority value %q", errUnsupportedToken, valueToken)
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyPRIORITY, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            wordLen,
			Mask:           binaryutil.NativeEndian.PutUint32(uint32(mask)),
			Xor:            make([]byte, wordLen),
		},
		&expr.Cmp{
			Op:       cmpOp,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(uint32(value)),
		},
	)

	return nil
}

func (c *ruleCompiler) parseMetaMark() error {
	token, err := c.next()
	if err != nil {
		return err
	}

	if token == "set" {
		return c.parseMetaMarkSet()
	}

	mark, err := strconv.ParseUint(token, 0, 32)
	if err != nil {
		slog.Warn("unsupported firewall mark match", "mark", token, "err", err)

		return fmt.Errorf("%w: mark match %q", errUnsupportedToken, token)
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(uint32(mark)),
		},
	)

	return nil
}

func (c *ruleCompiler) parseMetaMarkSet() error {
	target, err := c.next()
	if err != nil {
		return err
	}

	if target == string(stmtCT) {
		if err := c.expect(string(metaMark)); err != nil {
			return err
		}

		c.exprs = append(
			c.exprs,
			&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
			&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
		)

		return nil
	}

	mark, err := strconv.ParseUint(target, 0, 32)
	if err != nil {
		slog.Warn("unsupported firewall mark value", "mark", target, "err", err)

		return fmt.Errorf("%w: mark value %q", errUnsupportedToken, target)
	}

	c.exprs = append(
		c.exprs,
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(uint32(mark))},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	)

	return nil
}

func (c *ruleCompiler) parseIP(ipv6 bool) error {
	field, err := c.next()
	if err != nil {
		return err
	}

	switch nftIPField(field) {
	case ipFieldProtocol:
		return c.parseIPProtocol(ipv6)
	case ipFieldNexthdr:
		return c.parseIP6Nexthdr(ipv6)
	case ipFieldSaddr:
		return c.parseIPAddr(ipv6, true)
	case ipFieldDaddr:
		return c.parseIPAddr(ipv6, false)
	case ipFieldDSCP:
		return c.parseDSCP(ipv6)
	default:
		slog.Warn("unsupported firewall ip field", "field", field)

		return fmt.Errorf("%w: ip field %q", errUnsupportedToken, field)
	}
}

func (c *ruleCompiler) parseIPProtocol(ipv6 bool) error {
	if ipv6 {
		slog.Warn("unsupported ip6 protocol field")

		return fmt.Errorf("%w: ip6 protocol", errUnsupportedToken)
	}

	name, err := c.next()
	if err != nil {
		return err
	}

	proto, err := protocolNumber(name)
	if err != nil {
		return err
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	)

	return nil
}

func (c *ruleCompiler) parseIP6Nexthdr(ipv6 bool) error {
	if !ipv6 {
		slog.Warn("unsupported ip nexthdr field")

		return fmt.Errorf("%w: ip nexthdr", errUnsupportedToken)
	}

	name, err := c.next()
	if err != nil {
		return err
	}

	proto, err := protocolNumber(name)
	if err != nil {
		return err
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       ipv6NexthdrOffset,
			Len:          1,
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	)

	return nil
}

func (c *ruleCompiler) parseIPAddr(ipv6, source bool) error {
	value, err := c.next()
	if err != nil {
		return err
	}

	offset := uint32(ipv4DaddrOffset)
	addrLen := uint32(ipv4AddrLen)
	keyType := nftables.TypeIPAddr
	if source {
		offset = ipv4SaddrOffset
	}

	if ipv6 {
		addrLen = ipv6AddrLen
		keyType = nftables.TypeIP6Addr
		offset = ipv6DaddrOffset
		if source {
			offset = ipv6SaddrOffset
		}
	}

	c.exprs = append(
		c.exprs,
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       offset,
			Len:          addrLen,
		},
	)

	if strings.HasPrefix(value, "@") {
		c.exprs = append(c.exprs, &expr.Lookup{SourceRegister: 1, SetName: value[1:]})

		return nil
	}

	if strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}") {
		return c.parseIPAddrSet(value, ipv6, keyType)
	}

	return c.parseIPPrefix(value, ipv6, addrLen)
}

func (c *ruleCompiler) parseIPAddrSet(
	value string,
	ipv6 bool,
	keyType nftables.SetDatatype,
) error {
	items, err := parseBraceList(value)
	if err != nil {
		return err
	}

	elements := make([][]byte, 0, len(items))
	for _, item := range items {
		addr, err := netip.ParseAddr(item)
		if err != nil || addr.Is6() != ipv6 {
			slog.Warn("unsupported firewall set address", "address", item)

			return fmt.Errorf("%w: address %q", errUnsupportedToken, item)
		}

		elements = append(elements, addr.AsSlice())
	}

	setName := c.addAnonSet(keyType, elements)
	c.exprs = append(c.exprs, &expr.Lookup{SourceRegister: 1, SetName: setName})

	return nil
}

func (c *ruleCompiler) parseIPPrefix(value string, ipv6 bool, addrLen uint32) error {
	var prefix netip.Prefix
	var err error
	if strings.Contains(value, "/") {
		prefix, err = netip.ParsePrefix(value)
	} else {
		var addr netip.Addr
		addr, err = netip.ParseAddr(value)
		if err == nil {
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
	}

	if err != nil || prefix.Addr().Is6() != ipv6 {
		slog.Warn("unsupported firewall prefix", "prefix", value)

		return fmt.Errorf("%w: prefix %q", errUnsupportedToken, value)
	}

	masked := prefix.Masked()
	if masked.Bits() < masked.Addr().BitLen() {
		mask := prefixMaskBytes(masked.Bits(), int(addrLen))
		c.exprs = append(
			c.exprs,
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            addrLen,
				Mask:           mask,
				Xor:            make([]byte, addrLen),
			},
		)
	}

	c.exprs = append(
		c.exprs,
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: masked.Addr().AsSlice()},
	)

	return nil
}

func (c *ruleCompiler) parseDSCP(ipv6 bool) error {
	valueToken, err := c.next()
	if err != nil {
		return err
	}

	value, err := strconv.ParseUint(valueToken, 0, 8)
	if err != nil || value > maxDSCP {
		slog.Warn("unsupported firewall dscp value", "dscp", valueToken)

		return fmt.Errorf("%w: dscp %q", errUnsupportedToken, valueToken)
	}

	if ipv6 {
		c.exprs = append(
			c.exprs,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseNetworkHeader,
				Offset:       ipv6TrafficClassOffset,
				Len:          ipv6TrafficClassLen,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            ipv6TrafficClassLen,
				Mask:           binaryutil.BigEndian.PutUint16(ipv6DSCPMask),
				Xor:            make([]byte, ipv6TrafficClassLen),
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     binaryutil.BigEndian.PutUint16(uint16(value) << ipv6DSCPShift),
			},
		)

		return nil
	}

	c.exprs = append(
		c.exprs,
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       ipv4DSCPOffset,
			Len:          1,
		},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            1,
			Mask:           []byte{ipv4DSCPMask},
			Xor:            []byte{0},
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(value << ipv4DSCPShift)}},
	)

	return nil
}

type nftPortDirection string

const (
	portDirectionSource nftPortDirection = "sport"
	portDirectionDest   nftPortDirection = "dport"
)

func (c *ruleCompiler) parsePort() error {
	direction, err := c.next()
	if err != nil {
		return err
	}

	var offset uint32
	switch nftPortDirection(direction) {
	case portDirectionSource:
		offset = transportSportOffset
	case portDirectionDest:
		offset = transportDportOffset
	default:
		slog.Warn("unsupported firewall port direction", "direction", direction)

		return fmt.Errorf("%w: port direction %q", errUnsupportedToken, direction)
	}

	portToken, err := c.next()
	if err != nil {
		return err
	}

	port, err := strconv.ParseUint(portToken, 10, 16)
	if err != nil {
		slog.Warn("unsupported firewall port value", "port", portToken, "err", err)

		return fmt.Errorf("%w: port %q", errUnsupportedToken, portToken)
	}

	c.exprs = append(
		c.exprs,
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       offset,
			Len:          transportPortLen,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(uint16(port)),
		},
	)

	return nil
}

func (c *ruleCompiler) parseCT() error {
	field, err := c.next()
	if err != nil {
		return err
	}

	switch nftCTField(field) {
	case ctFieldState:
		return c.parseCTState()
	case ctFieldMark:
		return c.parseCTMark()
	default:
		slog.Warn("unsupported firewall ct field", "field", field)

		return fmt.Errorf("%w: ct %q", errUnsupportedToken, field)
	}
}

func (c *ruleCompiler) parseCTState() error {
	value, err := c.next()
	if err != nil {
		return err
	}

	mask, err := ctStateMask(value)
	if err != nil {
		return err
	}

	c.exprs = append(
		c.exprs,
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            ctStateLen,
			Mask:           binaryutil.NativeEndian.PutUint32(mask),
			Xor:            make([]byte, ctStateLen),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, ctStateLen)},
	)

	return nil
}

func (c *ruleCompiler) parseCTMark() error {
	opToken, err := c.next()
	if err != nil {
		return err
	}

	if opToken == "set" {
		if err := c.expect(string(stmtMeta)); err != nil {
			return err
		}

		if err := c.expect(string(metaMark)); err != nil {
			return err
		}

		c.exprs = append(
			c.exprs,
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: 1},
		)

		return nil
	}

	cmpOp, err := parseCmpOp(opToken)
	if err != nil {
		return err
	}

	valueToken, err := c.next()
	if err != nil {
		return err
	}

	value, err := strconv.ParseUint(valueToken, 0, 32)
	if err != nil {
		slog.Warn("unsupported firewall ct mark", "value", valueToken, "err", err)

		return fmt.Errorf("%w: ct mark %q", errUnsupportedToken, valueToken)
	}

	c.exprs = append(
		c.exprs,
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Cmp{
			Op:       cmpOp,
			Register: 1,
			Data:     binaryutil.NativeEndian.PutUint32(uint32(value)),
		},
	)

	return nil
}

func (c *ruleCompiler) parseLimit() error {
	if err := c.expect("rate"); err != nil {
		return err
	}

	rateSpec, err := c.next()
	if err != nil {
		return err
	}

	rateText, ok := strings.CutSuffix(rateSpec, "/second")
	if !ok {
		slog.Warn("unsupported firewall limit rate", "rate", rateSpec)

		return fmt.Errorf("%w: limit rate %q", errUnsupportedToken, rateSpec)
	}

	rate, err := strconv.ParseUint(rateText, 10, 64)
	if err != nil {
		slog.Warn("invalid firewall limit rate", "rate", rateSpec, "err", err)

		return fmt.Errorf("%w: limit rate %q", errUnsupportedToken, rateSpec)
	}

	c.exprs = append(
		c.exprs,
		&expr.Limit{
			Type:  expr.LimitTypePkts,
			Rate:  rate,
			Unit:  expr.LimitTimeSecond,
			Burst: defaultLimitBurst,
		},
	)

	return nil
}

func (c *ruleCompiler) parseLog() error {
	if err := c.expect("prefix"); err != nil {
		return err
	}

	prefixToken, err := c.next()
	if err != nil {
		return err
	}

	prefix, err := unquoteIfNeeded(prefixToken)
	if err != nil {
		return err
	}

	c.exprs = append(
		c.exprs,
		&expr.Log{
			Key:  1 << unix.NFTA_LOG_PREFIX,
			Data: []byte(prefix),
		},
	)

	return nil
}

func (c *ruleCompiler) parseNAT(kind expr.NATType) error {
	if err := c.expect("to"); err != nil {
		return err
	}

	addrToken, err := c.next()
	if err != nil {
		return err
	}

	addr, err := netip.ParseAddr(addrToken)
	if err != nil || !addr.Is4() {
		slog.Warn("unsupported firewall NAT address", "address", addrToken)

		return fmt.Errorf("%w: NAT address %q", errUnsupportedToken, addrToken)
	}

	c.exprs = append(
		c.exprs,
		&expr.Immediate{Register: 1, Data: addr.AsSlice()},
		&expr.NAT{Type: kind, Family: unix.NFPROTO_IPV4, RegAddrMin: 1},
	)

	return nil
}

func parseBraceList(token string) ([]string, error) {
	inner := strings.TrimSpace(token[1 : len(token)-1])
	if inner == "" {
		slog.Warn("empty firewall set literal")

		return nil, fmt.Errorf("%w: empty set literal", errUnsupportedToken)
	}

	parts := strings.Split(inner, ",")

	values := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			slog.Warn("empty firewall set element")

			return nil, fmt.Errorf("%w: empty set element", errUnsupportedToken)
		}

		values = append(values, trimmed)
	}

	return values, nil
}

func unquoteIfNeeded(token string) (string, error) {
	if strings.HasPrefix(token, "\"") {
		value, err := strconv.Unquote(token)
		if err != nil {
			slog.Warn("invalid quoted firewall token", "token", token, "err", err)

			return "", fmt.Errorf("%w: quoted string %q", errUnsupportedToken, token)
		}

		return value, nil
	}

	return token, nil
}

func padIfName(name string) []byte {
	padded := make([]byte, ifNameLen)
	copy(padded, name)

	return padded
}

func protocolNumber(name string) (byte, error) {
	switch nftProtoName(name) {
	case protoNameICMP:
		return protocolNumICMP, nil
	case protoNameICMPv6, protoNameICMPv6Alt:
		return protocolNumICMPv6, nil
	case protoNameTCP:
		return protocolNumTCP, nil
	case protoNameUDP:
		return protocolNumUDP, nil
	case protoNameGRE:
		return protocolNumGRE, nil
	case protoNameIPIP:
		return protocolNumIPIP, nil
	case protoNameIPv6InIPv4, protoNameIPv6Alt:
		return protocolNumIPv6, nil
	default:
		slog.Warn("unsupported firewall protocol", "protocol", name)

		return 0, fmt.Errorf("%w: protocol %q", errUnsupportedToken, name)
	}
}

func ctStateMask(value string) (uint32, error) {
	var mask uint32

	for part := range strings.SplitSeq(value, ",") {
		switch part {
		case stateNew:
			mask |= ctStateNew
		case stateEstablished:
			mask |= ctStateEstablished
		case "related":
			mask |= ctStateRelated
		default:
			slog.Warn("unsupported firewall ct state", "state", part)

			return 0, fmt.Errorf("%w: ct state %q", errUnsupportedToken, part)
		}
	}

	return mask, nil
}

func parseCmpOp(token string) (expr.CmpOp, error) {
	switch nftCmpOperator(token) {
	case cmpOpEqual:
		return expr.CmpOpEq, nil
	case cmpOpNotEqual:
		return expr.CmpOpNeq, nil
	default:
		slog.Warn("unsupported firewall comparison operator", "operator", token)

		return 0, fmt.Errorf("%w: comparison %q", errUnsupportedToken, token)
	}
}
