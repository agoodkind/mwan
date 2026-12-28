# BlueField-2 one-time host setup

Perform these steps once on a fresh BlueField-2 card before running mwan.
Adjust PCI addresses, physical port names, MAC addresses, and Sub-Function
counts to match the local topology. See [Open vSwitch prerequisites](README.md)
for the required runtime settings.

1. Enable firmware parameter `LAG_RESOURCE_ALLOCATION` with `mlxconfig`.
   Reboot the card so the firmware setting takes effect.

   ```sh
   mst start
   mlxconfig -d 03:00.0 -y s LAG_RESOURCE_ALLOCATION=1
   reboot
   ```

   Check the firmware setting after the card boots:

   ```sh
   mlxconfig -d 03:00.0 -e q LAG_RESOURCE_ALLOCATION
   ```

   Both current and next-boot values must report `PRE_ALLOCATION(1)`.

2. Configure OVS-DOCA settings with `ovs-vsctl`. Set `doca-init`, `hw-offload`,
   and `hw-offload-ct-unidir-udp-enabled` to `true` on DOCA 3.6.0 or newer so
   one-way reverse IPv4 UDP downloads offload to hardware. Restart the
   `openvswitch-switch` service to apply those settings.

   ```sh
   ovs-vsctl --no-wait set Open_vSwitch . \
       other_config:doca-init=true \
       other_config:hw-offload=true \
       other_config:hw-offload-ct-unidir-udp-enabled=true
   systemctl restart openvswitch-switch
   ```

   Check the OVS database and daemon log:

   ```sh
   ovs-vsctl get Open_vSwitch . other_config:hw-offload-ct-unidir-udp-enabled
   grep 'Conntrack unidirectional UDP offloading is' /var/log/openvswitch/ovs-vswitchd.log | tail -n 1
   ```

   The database query must return `"true"`. The log line must report enabled
   unidirectional UDP offloading.

   To protect ARP and BGP control-plane packets from software receive-queue
   overflow during un-offloaded traffic floods, configure three additional
   OVS-DOCA host settings:

   - `other_config:max-idle=60000` extends hardware megaflow aging from 10
     seconds to 60 seconds so offloaded ARP and NDP rules stay active on the
     chip past Linux's 15-to-45-second neighbor refresh cycle.
   - `other_config:pmd-cpu-mask=0xc0` assigns two Poll Mode Driver (PMD)
     cores on the 8-core BlueField-2 card, leaving six Arm cores for Linux,
     `mwan-daemon`, and BGP. Pair this mask with `n_rxq=2` in `network.json`
     under `ovs.port[].options` on physical ports `p0` and `p1`.
   - `other_config:gpr-mode=all-ports` with `per-core-meter-rate` enables
     Guaranteed Packet Rate (GPR) metering on software-punted packets without
     restarting `ovs-vswitchd`. When `per-port-meter-rate` is omitted,
     OVS-DOCA computes the per-port cap automatically from
     `per-core-meter-rate`, the active PMD core count, and the attached port
     count.

   ```sh
   ovs-vsctl --no-wait set Open_vSwitch . \
       other_config:max-idle=60000 \
       other_config:pmd-cpu-mask=0xc0 \
       other_config:gpr-mode=all-ports \
       other_config:per-core-meter-rate=<rate-in-pps>
   systemctl restart openvswitch-switch
   ```

3. Create a host boot script and systemd unit outside the mwan repository.
   Order the boot unit after `openibd.service` and `local-fs.target`. Order
   it before `ovs-vswitchd.service`. Include `systemd-udev-trigger.service`
   in the `After` list. That ordering waits for udev device naming before
   `devlink` runs.

   In the boot script, enable runtime `esw_multiport` on both PCI functions.
   Create each DOCA Sub-Function required by the local topology and bind its
   auxiliary driver. Bring the physical network ports up. Run
   `/usr/sbin/setup_hugepages.sh` at the end of the script because
   `openibd.service` clears hugepages earlier in boot. The PCI addresses,
   Sub-Function count, and MAC address in the example below depend on the
   local topology.

   Example boot script `/usr/local/sbin/bf2-host-setup.sh`:

   ```sh
   #!/usr/bin/env bash
   set -euo pipefail

   for pf in pci/0000:03:00.0 pci/0000:03:00.1; do
       devlink dev param set "$pf" name esw_multiport value true cmode runtime
   done

   # Repeat for each DOCA Sub-Function required by the local topology.
   port_id=$(/opt/mellanox/iproute2/sbin/mlxdevm port show | awk '/^pci\/0000:03:00\.0\// && /sfnum 10($| )/ { sub(/:$/, "", $1); print $1; exit }')
   if [ -z "$port_id" ]; then
       /opt/mellanox/iproute2/sbin/mlxdevm port add pci/0000:03:00.0 flavour pcisf pfnum 0 sfnum 10
       port_id=$(/opt/mellanox/iproute2/sbin/mlxdevm port show | awk '/^pci\/0000:03:00\.0\// && /sfnum 10($| )/ { sub(/:$/, "", $1); print $1; exit }')
   fi
   /opt/mellanox/iproute2/sbin/mlxdevm port function set "$port_id" hw_addr 02:00:00:00:10:02 trust on state active

   aux_dev=$(dirname "$(grep -lx 10 /sys/bus/auxiliary/devices/mlx5_core.sf.*/sfnum | head -n 1)")
   aux_name=$(basename "$aux_dev")
   if [ -e "/sys/bus/auxiliary/drivers/mlx5_core.sf_cfg/$aux_name" ]; then
       printf '%s' "$aux_name" > /sys/bus/auxiliary/drivers/mlx5_core.sf_cfg/unbind
   fi
   if [ ! -e "/sys/bus/auxiliary/drivers/mlx5_core.sf/$aux_name" ]; then
       printf '%s' "$aux_name" > /sys/bus/auxiliary/drivers/mlx5_core.sf/bind
   fi

   ip link set p0 up
   ip link set p1 up
   /usr/sbin/setup_hugepages.sh
   ```

   Example systemd unit `/etc/systemd/system/bf2-host-setup.service`:

   ```ini
   [Unit]
   Description=BlueField-2 multiport and DOCA Sub-Function setup
   DefaultDependencies=no
   After=openibd.service systemd-udev-trigger.service local-fs.target
   Before=ovs-vswitchd.service openvswitch-switch.service network.target

   [Service]
   Type=oneshot
   RemainAfterExit=yes
   ExecStart=/usr/local/sbin/bf2-host-setup.sh

   [Install]
   WantedBy=multi-user.target
   RequiredBy=ovs-vswitchd.service
   ```

   Make the script executable, enable the unit, and check its results:

   ```sh
   chmod 0755 /usr/local/sbin/bf2-host-setup.sh
   systemctl daemon-reload
   systemctl enable --now bf2-host-setup.service
   devlink dev param show pci/0000:03:00.0 name esw_multiport
   grep -E 'HugePages_(Total|Free)' /proc/meminfo
   ```

   Parameter `esw_multiport` must report `value true`. Field `HugePages_Total`
   must be nonzero.

4. Prevent `systemd-networkd` and `NetworkManager` from claiming Sub-Function
   interfaces that mwan manages. Stock BlueField file
   `/usr/lib/systemd/network/05-mlnx-dp.network` matches Sub-Function
   interfaces. That default unit starts a DHCPv6 client that binds UDP port
   `546` and blocks the mwan DHCPv6 client.

   Stock BlueField file `/etc/NetworkManager/conf.d/40-mlnx.conf` ignores
   `driver:mlx5_core` and misses Sub-Function ports reporting driver
   `mlx5_core.sf`. NetworkManager claims those ports at boot and sets
   `addr_gen_mode` to `1`. That setting stops Linux from creating a `fe80::`
   link-local IPv6 address on the port.

   Create `/etc/systemd/network/00-mwan-unmanaged.network` with `Unmanaged=yes`
   in the `[Link]` section. Scope the `[Match]` section to the Sub-Function
   interface names that mwan manages. Adjust the interface list in the example
   to match the local topology.

   Example network file `/etc/systemd/network/00-mwan-unmanaged.network`:

   ```ini
   [Match]
   Name=enp3s0f0s12 enp3s0f1s0

   [Link]
   Unmanaged=yes
   ```

   Create `/etc/NetworkManager/conf.d/41-mwan-sf.conf` so NetworkManager leaves
   all Mellanox Sub-Function ports unmanaged:

   ```ini
   [keyfile]
   unmanaged-devices+=driver:mlx5_core.sf
   ```

   Reload both services and check each managed Sub-Function interface:

   ```sh
   networkctl reload
   nmcli general reload
   networkctl status enp3s0f0s12
   nmcli device status
   ```

   Command `networkctl status` must report `unmanaged` in the `State` line and
   `nmcli device status` must report `unmanaged` for each Sub-Function port.

5. Install the required host packages on the card before installing
   `mwan-daemon`. Install `sysrepo` and `rousette` first. Install `nghttpx` as
   well and provide its reverse proxy configuration.

   Copy the `mwan-daemon` binary to `/usr/local/bin/mwan-daemon`. Place the
   gateway configuration files in `/etc/mwan/`. Follow
   [install/README.md](../../install/README.md) to copy the static unit files,
   sysctl configuration, and YANG schemas, then enable these four systemd
   services:

   - `mwan-daemon.service`
   - `mwan-link-setup.service`
   - `rousette.service`
   - `nghttpx-wanconfig.service`

   ```sh
   install -m 0755 ./mwan-daemon /usr/local/bin/mwan-daemon
   systemctl daemon-reload
   systemctl enable \
       mwan-daemon.service \
       mwan-link-setup.service \
       rousette.service \
       nghttpx-wanconfig.service
   ```

   Check that systemd enabled all four services:

   ```sh
   systemctl is-enabled \
       mwan-daemon.service \
       mwan-link-setup.service \
       rousette.service \
       nghttpx-wanconfig.service
   ```

   Every unit must report `enabled`.

6. Reboot the card once and verify readiness after boot.

   ```sh
   reboot
   ```

   Run these checks after the card returns:

   ```sh
   journalctl -b | grep -iE 'ordering cycle|Found ordering'
   devlink dev param show pci/0000:03:00.0 name esw_multiport
   ovs-vsctl get Open_vSwitch . other_config:doca-init other_config:hw-offload other_config:hw-offload-ct-unidir-udp-enabled
   systemctl is-active \
       mwan-daemon.service \
       mwan-link-setup.service \
       rousette.service \
       nghttpx-wanconfig.service
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ```

   The journal search must return zero matches for ordering cycles. Parameter
   `esw_multiport` must report `true`. Settings `doca-init`, `hw-offload`, and
   `hw-offload-ct-unidir-udp-enabled` must report `"true"`. All four enabled
   systemd services must report `active`. Command `ovs-ofctl` must list the
   installed OpenFlow rules.
