package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"math"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
)

var (
	errRoutingNumberRange = errors.New("is outside 0 to")
	errPolicySourcePrefix = errors.New("source rule has no configured prefix")
)

// PolicyRuleKey identifies a policy rule by connection ID, family, and kind.
type PolicyRuleKey struct {
	ConnectionID connectionid.ID
	Family       Family
	Kind         interfaceintent.PolicyRuleKind
}

// String joins the encoded connection ID, family, and kind with "|".
//
// Policy planners and tests call String to key rules uniquely across
// connections, address families, and match kinds.
//
// Example:
//
//	IPv6 fwmark rule for connection "isp1" formats as "isp1|ipv6|fwmark" in
//	the planned policy rule map.
func (k PolicyRuleKey) String() string {
	return encodeKey(k.ConnectionID.String(), string(k.Family), string(k.Kind))
}

func routingNumber(connID string, leaf string, value int) (uint32, error) {
	if value < 0 || uint64(value) > math.MaxUint32 {
		err := fmt.Errorf(
			"wan %s: %s %d %w %d",
			connID,
			leaf,
			value,
			errRoutingNumberRange,
			uint32(math.MaxUint32),
		)
		slog.Error("networkjson: provider routing number outside uint32", "err", err)

		return 0, err
	}

	return uint32(value), nil
}

// PolicyRules builds policy routing rules indexed by PolicyRuleKey.
//
// Rules for delegated IPv6 sources carry an invalid Source prefix because
// only the running daemon learns the delegated prefix from DHCPv6-PD.
//
// Example:
//
//	Provider "isp1" with table 100 and mark 0x100 emits fwmark and source
//	policy rules keyed by connection ID, family, and rule kind.
func (c *Config) PolicyRules() (map[PolicyRuleKey]interfaceintent.PolicyRule, error) {
	rules := make(map[PolicyRuleKey]interfaceintent.PolicyRule)

	for connID, entry := range c.WAN {
		if _, err := routingNumber(connID, "table-id", entry.TableID); err != nil {
			return nil, err
		}

		mark, markErr := routingNumber(connID, "fw-mark", entry.FwMark)
		if markErr != nil {
			return nil, markErr
		}

		if _, err := routingNumber(connID, "fw-mark-prio", entry.FwMarkPrio); err != nil {
			return nil, err
		}

		if _, err := routingNumber(connID, "from-prio", entry.FromPrio); err != nil {
			return nil, err
		}

		prefixTranslation, externalConfigured, external := entry.TranslationV6.PolicySource()

		provider := interfaceintent.NewPolicyProvider(
			connectionid.ID(connID),
			entry.TableID,
			mark,
			entry.FwMarkPrio,
			entry.FromPrio,
			entry.TranslationV4 != nil,
			entry.V4Source,
			entry.TranslationV6 != nil,
			prefixTranslation,
			externalConfigured,
			external,
		)
		for _, rule := range interfaceintent.ConfiguredPolicyRules(provider) {
			if rule.SourceKind == interfaceintent.PolicySourceConfigured && !rule.Source.IsValid() {
				err := fmt.Errorf("wan %s: %s %w", connID, rule.Family, errPolicySourcePrefix)
				slog.Error("networkjson: configured policy source missing", "err", err)

				return nil, err
			}

			key := PolicyRuleKey{
				ConnectionID: rule.ConnectionID,
				Family:       Family(rule.Family),
				Kind:         rule.Kind,
			}
			rules[key] = rule
		}
	}

	return rules, nil
}
