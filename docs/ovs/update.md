# Update mwan on a BlueField-2 card

Use these steps to install a newer `mwan` binary, return to a saved binary, or
reload a changed network document on a BlueField-2 card. Complete the one-time
host setup in [setup.md](setup.md) before using this guide.

## Prerequisites

Enable RFC 4724 graceful restart helper mode on the downstream router before
updating `mwan`. By default, `mwan agent` advertises BGP graceful restart with
a 30-second restart timer.

In the card tests cited in this guide, upload traffic entered card physical
port `p1` and exited card physical port `p0`. Download traffic entered card
physical port `p0` and exited card physical port `p1`.

In card tests, a downstream router with graceful restart enabled kept route
`2001:db8:ffff::1/128` across every `mwan-agent.service` restart under 30
seconds. A downstream router with graceful restart disabled deleted that route
for 2 seconds during the restart. When `mwan-agent.service` stayed stopped for
40 seconds, the downstream router deleted the route at 30 seconds and restored
it 2 seconds after startup.

Restart `mwan-ifmgr@wan.service` and `mwan-agent.service` in one command during
a binary update to run both processes from the new binary. In card tests,
restarting `mwan-ifmgr@wan.service` alone kept route `2001:db8:ffff::1/128`
active in the downstream router for 40 of 40 seconds. Stopping
`mwan-ifmgr@wan.service` cleanly for 120 seconds kept that route active for 160
of 160 seconds. Sending `SIGKILL` to `mwan ifmgr` made the agent withdraw that
route for 11 seconds. Service `mwan-agent.service` restored that route after
`systemd` restarted the manager.

## 1. Update mwan to a new version

1. Copy the installed binary to a backup file. In card tests at 4.0 Gbit/s
   bidirectional UDP and uncapped 16-stream TCP, this step lost 0 packets. All
   BGP routes remained active.

   ```sh
   cp -f /usr/local/bin/mwan /usr/local/bin/mwan.prev
   ```

2. Install the new binary to `/usr/local/bin/mwan`. In card tests, replacing
   the binary on disk lost 0 packets. Running services and OpenFlow rules
   stayed in place.

   ```sh
   install -m 0755 ./mwan /usr/local/bin/mwan
   ```

3. Refresh the embedded systemd units and sysctl settings. This command also
   refreshes the YANG schemas. In card tests, this step did not restart active
   services and lost 0 packets. When a unit file changes, `mwan install`
   reloads systemd automatically. The operator does not need to run
   `systemctl daemon-reload`.

   ```sh
   /usr/local/bin/mwan install --role wan --apply
   ```

4. Restart both `mwan` services together. In card tests across 40-second
   4.0 Gbit/s bidirectional UDP runs (14,285,760 packets each way), OVS kept
   all 665 rules and 3 groups intact. At MTU 1,500, upload lost 3 packets and
   download lost 2 packets, totaling 5 packets in the card internal queue. At
   MTU 1,600, upload lost 0 packets and download lost 5 packets, totaling 5
   packets in the card internal queue. Uncapped 16-stream TCP continued at
   19.55 to 19.59 Gbit/s upload and 22.56 to 22.72 Gbit/s download. The
   downstream router kept route `2001:db8:ffff::1/128` for 40 of 40 seconds
   across all 4 passes.

   ```sh
   systemctl restart mwan-ifmgr@wan.service mwan-agent.service
   ```

5. Check the active version, service status, WAN health verdicts, and OVS rules
   and groups. Wait until `/var/run/mwan-health.state` reports every configured
   WAN connection as healthy.

   ```sh
   /usr/local/bin/mwan version
   systemctl is-active mwan-ifmgr@wan.service mwan-agent.service
   cat /var/run/mwan-health.state
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   The table lists the expected output for each verification command.

   Expected verification output:

   | Command | Expected output |
   |---|---|
   | `/usr/local/bin/mwan version` | Prints the new commit hash and binary hash |
   | `systemctl is-active mwan-ifmgr@wan.service mwan-agent.service` | Prints `active` on two lines |
   | `cat /var/run/mwan-health.state` | Lists each healthy WAN connection such as `isp-a:healthy` |
   | `ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> \| wc -l` | Matches the installed OpenFlow rule count |
   | `ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>` | Lists each select group and healthy bucket weight |

## 2. Go back to the previous version

1. Copy the saved backup binary back to `/usr/local/bin/mwan`. In card tests,
   restoring the binary file on disk lost 0 packets.

   ```sh
   install -m 0755 /usr/local/bin/mwan.prev /usr/local/bin/mwan
   ```

2. Reapply the unit files and schemas from the restored binary. In card tests,
   this step did not restart active services and lost 0 packets. When a unit
   file changes, the installer reloads systemd automatically. The operator does
   not need to run `systemctl daemon-reload`.

   ```sh
   /usr/local/bin/mwan install --role wan --apply
   ```

3. Restart both `mwan` services together. In card tests across 40-second
   4.0 Gbit/s bidirectional UDP runs (14,285,760 packets each way), OVS kept
   all 665 rules and 3 groups intact. At MTU 1,500, upload lost 5 packets and
   download lost 0 packets, totaling 5 packets in the card internal queue. At
   MTU 1,600, upload lost 5 packets and download lost 5 packets, totaling 10
   packets in the card internal queue. Uncapped 16-stream TCP continued at
   19.56 Gbit/s upload and 22.58 to 22.84 Gbit/s download. The downstream router
   kept route `2001:db8:ffff::1/128` for 40 of 40 seconds across all 4 passes.

   ```sh
   systemctl restart mwan-ifmgr@wan.service mwan-agent.service
   ```

4. Confirm the restored version, active services, WAN health verdicts, and OVS
   rules and groups.

   ```sh
   /usr/local/bin/mwan version
   systemctl is-active mwan-ifmgr@wan.service mwan-agent.service
   cat /var/run/mwan-health.state
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   Command `mwan version` must print the previous binary hash. Both systemd
   units must print `active`.

## 3. Apply a configuration-only change with SIGHUP

1. Validate `/etc/mwan/network.json` against the installed YANG schemas before
   reloading. In card tests, schema validation read files from disk and lost 0
   packets.

   ```sh
   /usr/local/bin/mwan debug check-network /etc/mwan/network.json /usr/local/share/wanconfig/yang
   ```

   Confirm the output prints `0 rejected` before reloading.

2. Send `SIGHUP` through `systemctl reload` to apply the configuration in place
   without a service restart. In card tests across 25-second 4.0 Gbit/s
   bidirectional UDP runs, the daemon kept its process ID and OVS kept all 665
   rules and 3 groups intact. The downstream router kept its BGP route for 25
   of 25 seconds in all 4 passes. At MTU 1,600, upload lost 0 packets and
   download lost 0 packets. At MTU 1,500, upload lost 8 packets and download
   lost 49 packets in the card internal queue outside the reload second.
   Uncapped TCP continued at 19.41 to 19.47 Gbit/s upload and 22.58 to
   22.59 Gbit/s download.

   ```sh
   systemctl reload mwan-ifmgr@wan.service
   ```

3. Check that the service stayed active with the prior process ID and verify
   WAN health and OVS state.

   ```sh
   systemctl show mwan-ifmgr@wan.service -p ActiveState,MainPID
   cat /var/run/mwan-health.state
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   Property `ActiveState` must report `active`. Property `MainPID` must match
   the process ID recorded before the reload.
