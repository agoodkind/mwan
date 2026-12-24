# MWAN packet forwarding performance

MWAN forwards packets in the configured dataplane rather than in `mwan-daemon`
userspace. With the `kernel` dataplane, Linux routes, policy rules, nftables
rules, and BPF programs forward packets in the kernel. With the `ovs`
dataplane, Open vSwitch forwards packets using OpenFlow rules and hardware
offload when the network card supports it. Available acceleration depends on
the configured dataplane, driver, and hardware.

## Attachment paths

The WAN attachment and the internal router attachment are independent. In a
virtualized deployment, separate internal router and gateway guests still use
host CPU to transfer packets across their virtual bridge. These diagrams show
PCI passthrough, virtual WAN, host bridge, and hardware-offloaded OVS
attachments.

### ISP NIC passed to a gateway guest

PCI passthrough assigns the physical NIC to the gateway guest. The WAN
attachment does not use a host bridge for packet transfer.

```mermaid
flowchart LR
  nic[ISP NIC] -->|PCI passthrough| gateway[Gateway guest kernel]
```

### ISP NIC attached to the virtualization host

A virtual WAN attaches the ISP NIC to the virtualization host. The host
transfers packets between that NIC and the gateway guest.

```mermaid
flowchart LR
  nic[ISP NIC] --> host[Host kernel]
  host --> bridge[Virtual bridge]
  bridge --> gateway[Gateway guest kernel]
```

### Router and gateway on one host bridge

Separate router and gateway guests use the host bridge for their shared
attachment. PCI passthrough on a WAN NIC does not remove this transfer.

```mermaid
flowchart LR
  lan[LAN] --> router[Router guest kernel]
  router --> bridge[Host bridge]
  bridge --> gateway[Gateway guest kernel]
  gateway --> nic[Passed through ISP NIC]
```

### OVS dataplane on a bare-metal host or DPU

With the `ovs` dataplane, `mwan-daemon` programs OpenFlow rules and groups on
an Open vSwitch bridge. On a DPU such as a BlueField-2 card with OVS-DOCA,
supported flows offload directly to the embedded switch hardware instead of
using the host CPU.

```mermaid
flowchart LR
  nic[ISP NIC] --> ovs[OVS bridge and eSwitch]
  ovs --> router[Internal router]
```
