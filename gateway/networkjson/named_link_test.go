//go:build cgo

package networkjson_test

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/networkload"
)

func TestLoadMWANOwnedNamedLink(t *testing.T) {
	t.Parallel()

	t.Run(
		"non-Ethernet without link container",
		func(t *testing.T) {
			t.Parallel()

			for _, ifType := range []string{"iana-if-type:other", "iana-if-type:propVirtual"} {
				t.Run(
					ifType,
					func(t *testing.T) {
						t.Parallel()
						named := `{ "name": "ovsbr0", "type": "` + ifType + `",
        "goodkind-mwan-steering:connection-id": "named-link",
        "goodkind-mwan-steering:owner": "mwan",
        "ietf-ip:ipv4": { "address": [ { "ip": "192.0.2.10", "prefix-length": 24 } ] },
        "ietf-ip:ipv6": { "address": [ { "ip": "2001:db8:1::10", "prefix-length": 64 } ] } },`
						body := strings.Replace(
							validDocument,
							`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
							named+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
							1,
						)
						loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
						if err != nil {
							t.Fatalf("Load: %v", err)
						}

						connection := requireConnection(t, loaded.Connections, "ovsbr0")
						if connection.ID != "named-link" ||
							connection.Owner != interfaceintent.OwnerMWAN ||
							connection.Link == nil ||
							connection.Link.Kind != interfaceintent.KindNamed {
							t.Fatalf("named connection = %+v", connection)
						}

						if connection.Link.MTU != nil ||
							connection.Link.HardwareAddress != "" ||
							connection.Link.BridgeMaster != "" {
							t.Fatalf("named link settings = %+v, want empty", connection.Link)
						}

						var linkClaims int

						for _, claim := range loaded.Claims {
							if claim.ConnectionID != connection.ID ||
								claim.Kind != interfaceintent.ResourceLink {
								continue
							}

							linkClaims++
							if claim.Key != "ovsbr0" ||
								claim.Writer != interfaceintent.WriterMWANLink {
								t.Fatalf("named link claim = %+v", claim)
							}
						}

						if linkClaims != 1 {
							t.Fatalf("named link claims = %d, want 1", linkClaims)
						}
					},
				)
			}
		},
	)

	t.Run(
		"non-Ethernet with optional link settings",
		func(t *testing.T) {
			t.Parallel()
			named := `{ "name": "br0", "type": "iana-if-type:bridge",
        "goodkind-mwan-steering:connection-id": "bridge-master",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {} },
      { "name": "virt0", "type": "iana-if-type:propVirtual",
        "goodkind-mwan-steering:connection-id": "named-opts",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {
          "mtu": 1400,
          "hardware-address": "02:00:5e:00:53:88",
          "bridge-master": "br0"
        } },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				named+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			connection := requireConnection(t, loaded.Connections, "virt0")
			if connection.Link == nil || connection.Link.Kind != interfaceintent.KindNamed {
				t.Fatalf("named link = %+v, want KindNamed", connection.Link)
			}

			if connection.Link.MTU == nil || *connection.Link.MTU != 1400 ||
				connection.Link.HardwareAddress != "02:00:5e:00:53:88" ||
				connection.Link.BridgeMaster != "br0" {
				t.Fatalf("named link settings = %+v", connection.Link)
			}
		},
	)

	t.Run(
		"physical Ethernet without match rejects empty link",
		func(t *testing.T) {
			t.Parallel()
			owned := `{ "name": "enphys0", "type": "iana-if-type:ethernetCsmacd",
        "goodkind-mwan-steering:connection-id": "phys-no-match",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": { "mtu": 1500 } },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				owned+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			if _, err := networkload.Load(
				writeDocument(t, body),
				schemaDirForTest(t),
			); err == nil ||
				!strings.Contains(err.Error(), "requires exactly one identity") {
				t.Fatalf("Ethernet without match error = %v, want identity error", err)
			}
		},
	)

	t.Run(
		"bridge without link container keeps KindBridge",
		func(t *testing.T) {
			t.Parallel()
			bridge := `{ "name": "br-owned", "type": "iana-if-type:bridge",
        "goodkind-mwan-steering:connection-id": "owned-bridge",
        "goodkind-mwan-steering:owner": "mwan" },`
			body := strings.Replace(
				validDocument,
				`{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				bridge+` { "name": "enmwanbr0", "type": "iana-if-type:other" }`,
				1,
			)
			loaded, err := networkload.Load(writeDocument(t, body), schemaDirForTest(t))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			connection := requireConnection(t, loaded.Connections, "br-owned")
			if connection.Link == nil || connection.Link.Kind != interfaceintent.KindBridge {
				t.Fatalf("bridge link = %+v, want KindBridge", connection.Link)
			}
		},
	)
}
