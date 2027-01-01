package nat64policy_test

import (
	"errors"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/nat64policy"
)

func uint16Ptr(value uint16) *uint16 {
	return &value
}

func TestValidateAcceptsValidModes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		rule nat64policy.Rule
	}{
		{
			name: "siit-6to4",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeSIIT,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            nil,
				SourceIPv4:      "10.240.65.2",
				DestinationIPv6: "",
				PoolStart:       "",
				PoolEnd:         "",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "siit-4to6",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeSIIT,
				Direction:       nat64policy.Dir4To6,
				Prefix:          "64:ff9b::/96",
				Zone:            nil,
				SourceIPv4:      "",
				DestinationIPv6: "fd00:10::2",
				PoolStart:       "",
				PoolEnd:         "",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "pool-6to4",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModePool,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            uint16Ptr(10),
				SourceIPv4:      "",
				DestinationIPv6: "",
				PoolStart:       "10.240.65.1",
				PoolEnd:         "10.240.65.254",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "bib-6to4",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeBIB,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            uint16Ptr(11),
				SourceIPv4:      "",
				DestinationIPv6: "",
				PoolStart:       "203.0.113.11",
				PoolEnd:         "203.0.113.11",
				PortMin:         uint16Ptr(40000),
				PortMax:         uint16Ptr(49999),
			},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				if err := nat64policy.Validate(tc.rule, nil); err != nil {
					t.Fatalf("Validate(%s) returned error: %v", tc.name, err)
				}
			},
		)
	}
}

func TestValidateRejectsInvalidRules(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		rule nat64policy.Rule
	}{
		{
			name: "non-96-prefix",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeSIIT,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/64",
				Zone:            nil,
				SourceIPv4:      "10.240.65.2",
				DestinationIPv6: "",
				PoolStart:       "",
				PoolEnd:         "",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "siit-with-zone",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeSIIT,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            uint16Ptr(4),
				SourceIPv4:      "10.240.65.2",
				DestinationIPv6: "",
				PoolStart:       "",
				PoolEnd:         "",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "pool-inverted-range",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModePool,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            uint16Ptr(10),
				SourceIPv4:      "",
				DestinationIPv6: "",
				PoolStart:       "10.240.65.200",
				PoolEnd:         "10.240.65.10",
				PortMin:         nil,
				PortMax:         nil,
			},
		},
		{
			name: "bib-inverted-ports",
			rule: nat64policy.Rule{
				Mode:            nat64policy.ModeBIB,
				Direction:       nat64policy.Dir6To4,
				Prefix:          "64:ff9b::/96",
				Zone:            uint16Ptr(11),
				SourceIPv4:      "",
				DestinationIPv6: "",
				PoolStart:       "203.0.113.11",
				PoolEnd:         "203.0.113.11",
				PortMin:         uint16Ptr(49999),
				PortMax:         uint16Ptr(40000),
			},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := nat64policy.Validate(tc.rule, nil)
				if !errors.Is(err, nat64policy.ErrInvalidRule) {
					t.Fatalf("Validate(%s) = %v, want ErrInvalidRule", tc.name, err)
				}
			},
		)
	}
}

func TestValidateDelegatesIPv4PortAndDeepCopies(t *testing.T) {
	t.Parallel()

	errPlaceholder := errors.New("bad placeholder")
	validator := nat64policy.AddressValidatorFunc(func(_ string, raw string) error {
		if !strings.HasPrefix(raw, "${ipv4-address:") {
			return errPlaceholder
		}

		return nil
	})

	rule := nat64policy.Rule{
		Mode:            nat64policy.ModeBIB,
		Direction:       nat64policy.Dir6To4,
		Prefix:          "64:ff9b::/96",
		Zone:            uint16Ptr(11),
		SourceIPv4:      "",
		DestinationIPv6: "",
		PoolStart:       "${ipv4-address:isp-a}",
		PoolEnd:         "${ipv4-address:isp-a}",
		PortMin:         uint16Ptr(40000),
		PortMax:         uint16Ptr(49999),
	}

	if err := nat64policy.Validate(rule, validator); err != nil {
		t.Fatalf("Validate with placeholder adapter returned error: %v", err)
	}

	copied := rule.Copy()
	*copied.PortMin = 41000
	if *rule.PortMin != 40000 {
		t.Fatalf("mutating Copy modified original PortMin to %d", *rule.PortMin)
	}
}
