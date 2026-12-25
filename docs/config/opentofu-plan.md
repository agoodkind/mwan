# Native network configuration planning contract

The OpenTofu provider validates known network documents against the authoritative YANG schema. It projects configured route, policy rule, and firewall changes by stable identity from one source document per gateway.

## Validation authority

The provider uses direct cgo and `libyang` for validation on `darwin/arm64`, `linux/amd64`, and `linux/arm64`. It runs authoritative YANG validation and shared Go semantic validation whenever `content` is known. It rejects null content and defers unknown content through OpenTofu data-source evaluation so dependent attributes remain unknown until evaluation succeeds.

Network planning validates content locally. It does not contact the gateway or write its configuration. The schema handle removes its temporary model directory when it closes.

Validation uses the embedded [schema](../../daemon/yangpub/schema), module inventory, and enabled features with `LYD_PARSE_STRICT`, `LYD_PARSE_NO_STATE`, `LYD_VALIDATE_PRESENT`, and `LYD_VALIDATE_NO_STATE`. Unknown nodes, invalid enums, invalid ranges, missing mandatory nodes in present containers, and state nodes fail validation. The provider does not permit a `GO_MK_CGO_OPTIONAL` bypass.

Native library and schema availability are mandatory. Initialization failures report the missing dependency or schema cause. The loader does not substitute semantic-only decoding after native initialization fails.

Pre-validation rejects malformed JSON, invalid UTF-8, trailing data, duplicate decoded member names, case-fold-equivalent member names, and lone UTF-16 surrogate escapes before native validation.

A minimal `libyang`-only package provides schema loading without sysrepo, daemon services, Linux netlink, or global contexts. It reuses the embedded schema metadata as the single module inventory.

Provider evaluation and gateway loading share byte validation and decoding over identical bytes, preserving gateway path-qualified errors, logging, and provider-entry rejection behavior. Provider evaluation converts every `Config.Rejected` entry into an error diagnostic with the interface and reason when available.

Gateway startup validates its network document against the same models. Valid original and canonical documents produce equal semantic configurations. Standalone `Decode` behavior does not establish schema acceptance.

## Canonical content and semantic order

`Canonicalize` changes formatting only. It removes insignificant whitespace and sorts object members by decoded name while keeping array order, string values, and numeric literals through `json.Number` rather than floating-point conversion.

Typed maps ignore system-ordered interface and route list ordering. Typed values normalize configured defaults and address representations through shared decoding. User-defined and operational ordering remains intact for networkd sections and entries, translation static mappings, DNS servers, health targets, and firewall rules. Reserved tables behave as a set.

Whitespace and object-member reordering do not change the canonical file or typed state. System-ordered array reordering can update the canonical file while typed maps remain equal. Explicit defaults and equivalent IPv6 spelling can also change the canonical file without changing typed values.

Typed map changes and canonical file changes can appear independently in the same plan.

## Existing configured projections

Configured projections reuse `interfaceintent.Connection`, `interfaceintent.RouteIntent`, and shared normalized derivation for `interfaces`, `routes`, and `provider_defaults`.

| Projection | Identity and values |
| --- | --- |
| `interfaces` | Keyed by interface name. Includes `name`, `type`, `enabled`, `owner`, `connection_id`, `roles`, and `provider_name`. |
| `routes` | Keyed by `<interface>|<family>|<destination>`. Includes `interface`, `family`, `destination`, nullable `gateway`, `table_id`, `metric`, and `source`. |
| `provider_defaults` | Keyed by `<connection-id>|<family>|<table-id>`. Includes `connection_id`, `interface`, `family`, `table_id`, `internal_destination`, and `internal_interface`. |

Projections use `ipv4` and `ipv6` family values and format prefixes with `netip.Prefix.String()`. Absent enabled values, non-provider provider names, and on-link gateways remain null.

Configured route destinations are canonical same-family prefixes without host bits. Gateways satisfy same-family and special-address checks. Configured route table IDs default to 254 and must equal 254. Metrics default to 0 and satisfy `uint32` checks, including the IPv6 metric 0 and 1024 equivalence used by kernel reconciliation.

Interface gateway shorthand appears under the corresponding default prefix, `0.0.0.0/0` or `::/0`, using table 254 and the configured `route-metric` (defaulting to 0). Shorthand entries report `source = "gateway"` and route-list entries report `source = "route"`. Combining a route-list default with shorthand for the same family fails validation.

An absent `owner` defaults to `networkd` when `link-files` is configured and `external` otherwise. Connection identity resolves from explicit `connection-id`, then provider name, then interface name.

Provider defaults exist only for configured translation families. DHCP or an IP container alone does not create an entry. Each entry uses the configured provider table and `internal-iface`, deriving the IPv4 internal destination from `internal-net-v4` and the IPv6 internal destination from the internal peer IPv6 edge address with prefix length 128.

Learned provider gateways and installed provider-default metrics stay outside this projection. Interface gateway shorthand and `route-metric` affect main-table configured routes. Explicit provider table `uint32` checks and invalid internal-destination diagnostics use the error format `wan %s: table-id %d is outside 0 to %d`.

## Configured policy rules

`policy_rules` uses shared configuration-only derivation with `<connection-id>|<family>|<kind>` keys. Mutable priority, mark, table, and selector values stay outside keys.

One shared identity encoder encodes `%` as `%25` and `|` as `%7C` inside each component before joining components with `|`. Existing `routes` and `provider_defaults` keys remain unchanged for compatibility.

The provider shares derivation with `wanroutes`, separating configuration calculation from runtime readiness and eligibility.

Each entry exposes `connection_id`, `family`, `kind`, `priority`, `table_id`, `mark`, `source`, `source_kind`, and `activation_conditions`. `kind` is `fwmark` or `source`. `source_kind` is `none`, `configured`, or `runtime`. `activation_conditions` lists shared daemon prerequisites. Concrete values unavailable from configuration are null.

Planning does not read health results, discovered gateways, leases, delegated prefixes, or runtime translation results. It does not invent kernel selector values and excludes runtime catch-all provider choice and health-based fallback rules, keeping configured conditional rules separate from currently installed rules.

## Configured firewall projections

`firewall_chains`, `firewall_rules`, and `firewall_sets` project the output of the shared firewall compiler.

`firewall.Compile` returns structured rule metadata with stable source identities so runtime nft rendering and provider projection consume the same compiler result.

Keys use `<family>|<table>|<chain>` for `firewall_chains`, `<family>|<table>|<chain>|<purpose>|<scope>` for `firewall_rules`, and `<family>|<table>|<set>` for `firewall_sets`. The shared identity encoder encodes each component. Source identities come from existing YANG source keys and logical compiler purposes, keeping mutable fields outside keys. Changing a natural source identity removes one key and adds another.

Rules do not use expression hashes, kernel handles, or whole-chain positions as identities. Deterministic occurrence disambiguation in `scope` distinguishes duplicates within the same source group without requiring new user JSON IDs.

Each rule exposes `key`, `family`, `table`, `chain`, `purpose`, `scope`, `action`, canonical `expression`, and applicable typed match fields (`source`, `destination`, `interface`, `output_interface`, and `mark`), with null for fields that do not apply. `interface` identifies the input interface. Each chain object includes an ordered `rule_order` list of rule keys separate from rule identity. Every projected firewall rule key appears exactly once in its owning chain's `rule_order`, and missing, duplicated, or cross-chain keys fail validation.

When the compiler uses sets, each `firewall_sets` entry exposes `family`, `table`, `set`, `key_type` as the nftables element type, and `elements` as the set of configured prefixes. Observed kernel handles and runtime-populated membership stay outside the projection.

## Provider state and plan behavior

The `mwan_network` data source returns `canonical_content` and the configured projections.

The `mwan_network_config` resource stores configured values in OpenTofu state. It requires the `interfaces`, `routes`, and `provider_defaults` maps. Schema version 1 includes optional rule maps with empty defaults. Upgrading version 0 state initializes these maps and preserves existing route identities. State additions alone do not establish that the kernel installed new rules.

Both provider objects share object types, conversion, and validation for identity-derived keys, allowed values, numeric ranges, and chain-order references. Configured attributes stay independent of computed copies. The resource does not support import or replacement modifiers.

Create and Update store planned values. Read preserves prior configured state without querying the gateway or kernel. Delete removes state. OpenTofu performs standard typed map and list diffing.

Reordering firewall rules changes each chain's `rule_order` without changing rule keys.

Route additions and removals appear under their route keys, and field changes update existing keys in place. A pending canonical-file dependency does not hide known typed changes.

Outputs are non-sensitive and exclude free-form networkd entries from typed maps. `canonical_content` includes the whole document. The steering schema does not define a secret leaf, so any secrets placed in free-form entries appear in file-content plans.

## Native release packages

Provider releases publish binaries for `darwin/arm64`, `linux/amd64`, and `linux/arm64` with native `libyang` and PCRE2 dependencies packaged statically where proven or bundled with relative loader paths.

The provider does not link `sysrepo` and does not require end users to install a C compiler, `libyang`, or PCRE2 separately.

Gateway and provider builds share pinned native source commits, release tags, signed archives, checksums, attestations, and embedded WAN installation files.

## Local gateway validation

Run `mwan-daemon check-network <network_json> <schema_dir>` to validate the
document. Run `mwan-daemon check-firewall <network_json> <schema_dir>` to apply
and inspect its firewall rules in an isolated network namespace. The
firewall check requires permission to create a Linux network namespace and
manage nftables rules. A provider plan cannot establish that the kernel will
accept the generated rules.
