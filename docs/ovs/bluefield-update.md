# Update mwan-daemon on a BlueField-2 card

Use these steps to install a newer `mwan-daemon` binary, return to a saved
binary, or reload a changed network document on a BlueField-2 card. Complete
the one-time host setup in [bluefield-setup.md](bluefield-setup.md) before using this guide.

## Prerequisites

Enable RFC 4724 BGP Graceful Restart helper mode on internal BGP peers before
updating `mwan-daemon`. By default, `mwan-daemon` runs the controller and BGP
speaker in one process and advertises BGP Graceful Restart with a 30-second
restart timer. BFD on internal BGP peers is optional; see
[docs/bgp/peering.md](../bgp/peering.md) for configuration and BIRD examples.

In the card tests cited in this guide, upload traffic entered card physical
port `p1` and exited card physical port `p0`. Download traffic entered card
physical port `p0` and exited card physical port `p1`.

In earlier two-process card tests, an internal router with graceful restart
enabled kept route `2001:db8:ffff::1/128` across every BGP speaker restart
under 30 seconds. An internal router with graceful restart disabled deleted
that route for 2 seconds during the restart. When the BGP speaker stayed
stopped for 40 seconds, the internal router deleted the route at 30 seconds
and restored it 2 seconds after startup.

## 1. Update mwan-daemon to a new version

1. Copy the installed binary to a backup file. In card tests at 4.0 Gbit/s
   bidirectional UDP and uncapped 16-stream TCP, this step lost 0 packets. All
   BGP routes remained active.

   ```sh
   cp -f /usr/local/bin/mwan-daemon /usr/local/bin/mwan-daemon.prev
   ```

2. Install the new binary to `/usr/local/bin/mwan-daemon`. In card tests,
   replacing the binary on disk lost 0 packets. Running services and OpenFlow
   rules stayed in place.

   ```sh
   install -m 0755 ./mwan-daemon /usr/local/bin/mwan-daemon
   ```

3. Update any changed static unit files, sysctl settings, or YANG schemas by
   following [install/README.md](../../install/README.md), then run
   `systemctl daemon-reload` if a unit file changed.

4. Restart `mwan-daemon.service`. In earlier card tests across 40-second
   4.0 Gbit/s bidirectional UDP runs (14,285,760 packets each way), OVS kept
   all 665 rules and 3 groups intact. At MTU 1,500, upload lost 3 packets and
   download lost 2 packets, totaling 5 packets in the card internal queue. At
   MTU 1,600, upload lost 0 packets and download lost 5 packets, totaling 5
   packets in the card internal queue. Uncapped 16-stream TCP continued at
   19.55 to 19.59 Gbit/s upload and 22.56 to 22.72 Gbit/s download. The
   internal router kept route `2001:db8:ffff::1/128` for 40 of 40 seconds
   across all 4 passes.

   ```sh
   systemctl restart mwan-daemon.service
   ```

5. Check the active version, service status, WAN health verdicts, and OVS rules
   and groups. Wait until `mwan-cli status` reports every configured WAN
   connection as healthy.

   ```sh
   /usr/local/bin/mwan-daemon version
   systemctl is-active mwan-daemon.service
   mwan-cli status
   mwan-cli ovs-rules
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   Expected verification output:

   | Command | Expected output |
   |---|---|
   | `/usr/local/bin/mwan-daemon version` | Prints the new commit hash and binary hash |
   | `systemctl is-active mwan-daemon.service` | Prints `active` |
   | `mwan-cli status` | Reports each configured WAN connection as `healthy` |
   | `ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> \| wc -l` | Matches the installed OpenFlow rule count |
   | `ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>` | Lists each select group and healthy bucket weight |

## 2. Go back to the previous version

1. Copy the saved backup binary back to `/usr/local/bin/mwan-daemon`. In card
   tests, restoring the binary file on disk lost 0 packets.

   ```sh
   install -m 0755 /usr/local/bin/mwan-daemon.prev /usr/local/bin/mwan-daemon
   ```

2. Restore any matching static unit files, sysctl settings, or YANG schemas
   from [install/README.md](../../install/README.md) and run
   `systemctl daemon-reload` if a unit file changed.

3. Restart `mwan-daemon.service`. In earlier card tests across 40-second
   4.0 Gbit/s bidirectional UDP runs (14,285,760 packets each way), OVS kept
   all 665 rules and 3 groups intact. At MTU 1,500, upload lost 5 packets and
   download lost 0 packets, totaling 5 packets in the card internal queue. At
   MTU 1,600, upload lost 5 packets and download lost 5 packets, totaling 10
   packets in the card internal queue. Uncapped 16-stream TCP continued at
   19.56 Gbit/s upload and 22.58 to 22.84 Gbit/s download. The internal router
   kept route `2001:db8:ffff::1/128` for 40 of 40 seconds across all 4 passes.

   ```sh
   systemctl restart mwan-daemon.service
   ```

4. Confirm the restored version, active service, WAN health verdicts, and OVS
   rules and groups.

   ```sh
   /usr/local/bin/mwan-daemon version
   systemctl is-active mwan-daemon.service
   mwan-cli status
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   Command `mwan-daemon version` must print the previous binary hash. Unit
   `mwan-daemon.service` must print `active`.

## 3. Apply a configuration-only change with SIGHUP

1. Validate `/etc/mwan/network.json` against the installed YANG schemas before
   reloading. In card tests, schema validation read files from disk and lost 0
   packets.

   ```sh
   /usr/local/bin/mwan-daemon check-network /etc/mwan/network.json /usr/local/share/wanconfig/yang
   ```

   Confirm the output prints `0 rejected` before reloading.

2. Send `SIGHUP` through `systemctl reload` to apply the configuration in place
   without a service restart. In earlier card tests across 25-second 4.0 Gbit/s
   bidirectional UDP runs, the daemon kept its process ID and OVS kept all 665
   rules and 3 groups intact. The internal router kept its BGP route for 25
   of 25 seconds in all 4 passes. At MTU 1,600, upload lost 0 packets and
   download lost 0 packets. At MTU 1,500, upload lost 8 packets and download
   lost 49 packets in the card internal queue outside the reload second.
   Uncapped TCP continued at 19.41 to 19.47 Gbit/s upload and 22.58 to
   22.59 Gbit/s download.

   ```sh
   systemctl reload mwan-daemon.service
   ```

3. Check that the service stayed active with the prior process ID and verify
   WAN health and OVS state.

   ```sh
   systemctl show mwan-daemon.service -p ActiveState,MainPID
   mwan-cli status
   ovs-ofctl -O OpenFlow15 dump-flows <bridge-name> | wc -l
   ovs-ofctl -O OpenFlow15 dump-groups <bridge-name>
   ```

   Property `ActiveState` must report `active`. Property `MainPID` must match
   the process ID recorded before the reload.
