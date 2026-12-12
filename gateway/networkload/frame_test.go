package networkload_test

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/networkload"
)

func TestOVSLinkMTUOperand(t *testing.T) {
	const reference = "${link-mtu:mwan-of-a}->reg0[1]"
	base := readFile(t, "testdata/ovs-openflow.json")
	base = replaceOnce(
		t,
		base,
		`"name": "set_field", "argument": "203.0.113.45->ip_src"`,
		`"name": "check_pkt_larger", "argument": "`+reference+`"`,
	)

	for _, test := range []struct {
		name, mtu, operand, want, rejection string
	}{
		{"tunnel", "1450", reference, "1464->reg0[1]", ""},
		{"larger link", "1550", reference, "1564->reg0[1]", ""},
		{"literal bytes", "", "1500->reg0[1]", "1500->reg0[1]", ""},
		{"missing MTU", "", reference, "", "set link/mtu"},
		{"missing interface", "1450", "${link-mtu:bad}->reg0[1]", "", "unknown interface"},
		{"frame too large", "65522", reference, "", "check_pkt_larger limit"},
		{"missing destination", "1450", "${link-mtu:mwan-of-a}", "", "field[bit]"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				document := replaceOnce(t, base, reference, test.operand)
				if test.mtu != "" {
					document = replaceOnce(
						t,
						document,
						`"name": "mwan-of-a", "type": "iana-if-type:other"`,
						`"name": "mwan-of-a", "type": "iana-if-type:other",`+
							`"goodkind-mwan-steering:link":{"mtu":`+test.mtu+`}`,
					)
				}

				settings, err := networkload.LoadOVS(
					writeDocument(t, document),
					"../yangpub/schema",
				)
				if test.rejection != "" {
					if err == nil || !strings.Contains(err.Error(), test.rejection) {
						t.Fatalf("LoadOVS error = %v, want %q", err, test.rejection)
					}

					return
				}

				if err != nil {
					t.Fatal(err)
				}

				if got := settings.OpenFlow.Flows[0].Actions[0].Argument; got != test.want {
					t.Fatalf("check_pkt_larger argument = %q, want %q", got, test.want)
				}
			},
		)
	}
}
