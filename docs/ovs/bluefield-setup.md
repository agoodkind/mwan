# BlueField-2 one-time host setup

Run these steps once on a fresh BlueField-2 card before starting mwan. Replace
the example PCI addresses, MAC addresses, Sub-Function numbers, and management
IPs with values for the local card. See [Open vSwitch prerequisites](README.md)
for runtime requirements.

## 1. Enable firmware pre-allocation

Turn on `LAG_RESOURCE_ALLOCATION` and reboot so the firmware applies it:

```sh
mst start
mlxconfig -d 03:00.0 -y s LAG_RESOURCE_ALLOCATION=1
reboot
```

Confirm both current and next-boot values report `PRE_ALLOCATION(1)`:

```sh
mlxconfig -d 03:00.0 -e q LAG_RESOURCE_ALLOCATION
```

## 2. Configure OVS-DOCA

Apply the OVS-DOCA `other_config` settings and restart `openvswitch-switch`:

| Setting | Value | Purpose |
| --- | --- | --- |
| `doca-init` | `true` | Enables the DOCA datapath. |
| `hw-offload` | `true` | Enables hardware flow offload. |
| `hw-offload-ct-ipv6-enabled` | `true` | Enables hardware offload for tracked IPv6 (`ct()`) connections. |
| `hw-offload-ct-unidir-udp-enabled` | `true` | Offloads one-way reverse IPv4 UDP downloads on DOCA 3.6.0 or newer. |
| `max-idle` | `60000` | Keeps hardware megaflows active for 60 s past Linux neighbor refresh timers. |
| `pmd-cpu-mask` | `0xc0` | Assigns two PMD cores on the 8-core card; pair with `n_rxq=2` on `p0` and `p1`. |
| `gpr-mode` | `all-ports` | Enables Guaranteed Packet Rate metering on software-punted packets. |
| `per-core-meter-rate` | `<rate-in-pps>` | Sets the per-core software meter rate; OVS-DOCA derives per-port caps automatically. |

```sh
ovs-vsctl --no-wait set Open_vSwitch . \
    other_config:doca-init=true \
    other_config:hw-offload=true \
    other_config:hw-offload-ct-ipv6-enabled=true \
    other_config:hw-offload-ct-unidir-udp-enabled=true \
    other_config:max-idle=60000 \
    other_config:pmd-cpu-mask=0xc0 \
    other_config:gpr-mode=all-ports \
    other_config:per-core-meter-rate=<rate-in-pps>
systemctl restart openvswitch-switch
```

## 3. Enable `esw_multiport` and hugepages on boot

Create `/etc/systemd/system/esw-multiport.service` so `esw_multiport` and
hugepages are ready after `openibd.service` and before `ovs-vswitchd.service`:

```ini
[Unit]
Description=Enable esw_multiport and hugepages for OVS-DOCA
DefaultDependencies=no
After=openibd.service systemd-udev-trigger.service local-fs.target
Before=ovs-vswitchd.service openvswitch-switch.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/sbin/devlink dev param set pci/0000:03:00.0 name esw_multiport value true cmode runtime
ExecStart=/sbin/devlink dev param set pci/0000:03:00.1 name esw_multiport value true cmode runtime
ExecStart=/usr/sbin/setup_hugepages.sh

[Install]
WantedBy=multi-user.target
```

Enable and start the unit:

```sh
systemctl daemon-reload
systemctl enable --now esw-multiport.service
```

## 4. Create DOCA Sub-Functions

Use NVIDIA's `mlnx-sf` tool and save one line per Sub-Function in
`/etc/mellanox/mlnx-sf.conf` so BlueField recreates them on every boot:

```sh
/sbin/mlnx-sf --action create --device 0000:03:00.0 --sfnum 12 --hwaddr 02:00:00:00:10:02 --enable-trust
```

## 5. Override stock `systemd-networkd` units

Stock BlueField images ship two vendor units that conflict with mwan and static
management addressing:

- `/usr/lib/systemd/network/05-mlnx-dp.network` runs a DHCPv6 client on
  Sub-Functions and blocks mwan's DHCPv6 client on UDP port `546`. Create
  `/etc/systemd/network/00-mwan-unmanaged.network` listing the mwan-managed
  Sub-Function ports:

  ```ini
  [Match]
  Name=enp3s0f0s12 enp3s0f1s0

  [Link]
  Unmanaged=yes
  ```

- `/usr/lib/systemd/network/02-oob.network` runs DHCP on `oob_net0` and
  attaches `VLAN=vlan4040` for the BMC management VLAN, overriding Netplan
  NetworkManager profiles at boot. When the card uses static management
  addresses, create `/etc/systemd/network/02-oob.network` and remove any
  conflicting `oob_net0` entry from `/etc/netplan/`:

  ```ini
  [Match]
  Name=oob_net0

  [Network]
  DHCP=no
  Address=192.0.2.10/24
  Address=2001:db8:100::10/64
  DNS=192.0.2.1
  IPv6AcceptRA=yes
  LinkLocalAddressing=ipv6
  VLAN=vlan4040

  [Route]
  Gateway=192.0.2.1
  Metric=50
  ```

Apply both overrides:

```sh
netplan generate
networkctl reload
networkctl reconfigure oob_net0
```

## 6. Install and enable mwan

Install `sysrepo`, `rousette`, and `nghttpx`, place the gateway configuration
in `/etc/mwan/`, and follow [install/README.md](../../install/README.md) to
install binaries, `41-mwan-sf.conf`, systemd units, sysctl settings, and YANG
schemas, and to enable the four mwan services.

## 7. Reboot and verify

Reboot the card once:

```sh
reboot
```

Confirm zero ordering cycles, active hardware offload, and running services:

```sh
journalctl -b | grep -iE 'ordering cycle|Found ordering'
devlink dev param show pci/0000:03:00.0 name esw_multiport
ovs-vsctl get Open_vSwitch . other_config:doca-init other_config:hw-offload other_config:hw-offload-ct-ipv6-enabled other_config:hw-offload-ct-unidir-udp-enabled
systemctl is-active mwan-daemon.service mwan-link-setup.service rousette.service nghttpx-wanconfig.service
ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
```
