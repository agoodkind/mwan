# Interface ownership

## Configuration and identity

Extend the existing [interface and routing model](wanconfig/model.md).
Keep one configuration representation from inventory through validation and
the served model. Reuse shared types; separate link intent from the networkd
renderer where required.

Give each connection a stable identity. Permit repeated provider names and
ASNs, the numbers that identify routing networks. Configure device matching,
MAC address, MTU, VLAN parent and tag, bridge membership, and family behavior.
MTU is the maximum packet size for an interface. Keep provider addresses,
prefix lengths, client identities, and route metrics configurable.

Separate configured intent, assignments learned from protocols, observed
kernel state, and the last apply result. A configured address is not proof
that the kernel installed it. An installed address is not proof that its
lease remains valid or that packets can be delivered.

## One writer per object

Assign an explicit writer to every managed link, address, route, and rule.
Observation may compare intended and observed state without changing either.
Never use two active managers as a comparison test.

| Object | Responsibility after transfer |
| --- | --- |
| Physical link settings, VLANs, and bridge membership | The link manager applies the configured settings and dependencies. |
| Static, acquired, and translation-derived interface addresses | The address manager reconciles addresses assigned to MWAN. |
| DHCP assignments and delegated prefixes | The protocol client negotiates assignments and publishes their deadlines. |
| IPv6 automatic addresses and discovered routers | Linux manages their lifetimes under MWAN's per-interface configuration. |
| Configured and acquired main-table routes | The interface manager applies its assigned routes. |
| Provider-table routes and policy rules | The existing WAN routing module applies routing policy. |
| Firewall, translation, and steering | The existing modules retain their responsibilities. |

Identify routes by family, table, destination, and relevant route attributes.
Account for kernel-generated routes and automatic addresses. Reconcile only
owned objects; preserve unrelated state. Repair deletion of owned routes
promptly through the existing event mechanism.

Transfer
on-link mapped address installation to the address manager at the same
boundary. Assign NPT's external prefix `::1/128` addresses to one journaled
address authority for configured and delegated prefixes under every connection
owner. Configured NPT intent authorizes only this edge address on a networkd
or external connection; acquisition, ordinary addresses, and routes retain
their configured owners. NPT consumes verified edge installation results
and retains translation ownership. Preserve an unchanged edge across an
owner change only while its link remains present with verified identity.
Deleting an MWAN-created VLAN removes its addresses; complete connection
transfer must verify recreation under the replacement owner. Remove obsolete
edges only after verifying removal of the
managed translation that references them. Reject foreign addresses rather
than adopting an address from equality with configured intent.
Preserve the routing and translation behavior, including source rules based on the live delegation.

An external address may require local assignment and address-resolution
replies, or the ISP may route it to MWAN. Represent that distinction explicitly.
A translation mapping alone must not imply local assignment.

Distinguish local DHCPv6 interface addresses, called IA_NA assignments, from
addresses intentionally forwarded to an internal router. Exclude local assignments from
destination NAT selection. Keep them in the BPF prefix translator's destination
exceptions wherever prefix translation would otherwise rewrite their
destination. Preserve destination NAT and prefix-translation exceptions for
intentional forwarding addresses. A local assignment must remain locally
deliverable even when it falls inside a translated external prefix.

Reject an unsupported setting before changing the interface.

## Address acquisition and validity

Support configured IPv4 addresses and DHCPv4 leases. Support configured IPv6
addresses, router discovery, automatic addresses, DHCPv6 address assignments,
and prefix delegation where configured. A router advertisement supplies IPv6
router and prefix information. SLAAC uses that information to configure an
interface address. DHCPv6 can assign an interface address or delegate a prefix
for another network. These are distinct assignments.

Use one active protocol client and identity per connection and protocol.
Coordinate DHCPv6 address assignment and delegation in that lifecycle.
Preserve configured client identifiers, including DHCPv6 DUID and IAID.
DUID identifies the client; IAID distinguishes an assignment association.

Track renewal, rebinding, and expiration. Rebinding requests renewal from
another server after the original server stops responding. Track preferred
and valid lifetimes for IPv6 assignments. Stop treating an expired assignment
as usable and update dependent routes and translation when assignments change.

Keep lease validity independent of forwarding health. A failed traffic probe
does not revoke a lease. A temporary DHCPv4 renewal timeout does not expire
an otherwise valid lease. Apply the protocol's rejection and expiration rules.

Persist MWAN-owned lease metadata and deadlines for protocol-correct restart
recovery. Verify recovered assignments before using them. Preserve matching
kernel state where valid. Do not reset an interface solely because the daemon
restarted.

## Startup, readiness, and history

Establish MWAN-341's protective firewall before enabling forwarding or starting
network operations that require that protection. Start independent connections
independently. An absent provider or unavailable address family must not stop
the others from starting.

Represent shared parents, bridge members, and acquired assignments as
dependencies. Preserve shared parents while another active interface depends
on them.

Use existing family eligibility and probe policy. Keep firewall protection,
lease validity, installed routes, and forwarding readiness distinguishable in
operational state. Changing an IPv6 assignment must not disable usable IPv4.

Publish the configured owner, acquisition state, assignments and deadlines,
installed addresses and routes, readiness, and last failed operation with its
timestamp. Record detailed transition history with connection identity,
address family, previous and new state, failed dependency, plain reason, and
time. Use the existing operational surface and logging facilities.
