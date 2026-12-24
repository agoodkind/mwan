# Setup for `bf2-clean-restart`

`mwan-fieldtest` installs [bf2_clean_restart_network.json](bf2_clean_restart_network.json) on the BlueField-2. It does not configure the load host `xr11`, BGP, or the gRPC listener. Apply the settings on this page before the first run.

## BlueField-2 `config.toml`

`mwan-daemon` reads BGP neighbors and the gRPC address from `/etc/mwan/config.toml`. The default route in namespace `probe` comes from this BGP session.

```toml
[api]
tcp_addr = "[::]:50051"

[bgp]
enabled = true
asn = 65000
router_id = "10.0.0.1"
next_hop_v6 = "fd00:10::1"

[[bgp.neighbors]]
address = "10.0.0.2"

[[bgp.neighbors_v6]]
address = "fd00:10::2"

[bgp.announce]
ipv4 = ["0.0.0.0/0"]
ipv6 = ["::/0"]

[daemon]
role = "wan"
reconcile_interval = "1s"
lease_directory = "/var/lib/mwan"

[daemon.modules.links]
state_file = "/var/lib/mwan/links.json"

[daemon.modules.addresses]
state_file = "/var/lib/mwan/addresses.json"

[daemon.modules.autoconfiguration]
state_file = "/var/lib/mwan/autoconfiguration.json"

[daemon.modules.health]
state_file = "/var/lib/mwan/health.state"
```

BGP Graceful Restart is on by default in `mwan-daemon`.

## Interfaces on `xr11`

Two network namespaces force packets between `nic0` and `nic1` to cross the BlueField-2.

| Namespace | Interface | BlueField-2 port | MAC address |
| --- | --- | --- | --- |
| `probe` | `nic0` | `p1` | `00:00:5e:00:53:01` |
| `isp` | `nic1` | `p0` | Hardware address |
| Root | `ens1f1` | `oob_net0` | Hardware address |

Set the MAC address of `nic0` to the value in the table. The OpenFlow return rules send packets to that address.

`mwan-fieldtest` sets the MTU of `nic0` and `nic1` for each run.

## Addresses and routes on `xr11`

| Namespace | Interface | Addresses | Routes |
| --- | --- | --- | --- |
| `probe` | `nic0` | `10.0.0.2/24`, `fd00:10::2/64` | BIRD installs `0.0.0.0/0` and `::/0` |
| `isp` | `nic1` | `203.0.113.1/24`, `2001:db8:30::ffff/64` | `2001:db8:10::/48` via `2001:db8:30::1` |
| `isp` | `lo` | `198.51.100.2/32`, `2001:db8:20::2/128` | None |

The ISP link uses `2001:db8:30::/64`, which is outside the translated prefix `2001:db8:10::/48`. OpenFlow rule `prefix-return` sends every packet for the translated prefix to the router side, including replies to the gateway itself.

Do not add a static default route in namespace `probe`. The test fails when BGP withdraws the default route, and a static route hides that withdrawal.

## BIRD in namespace `probe`

BIRD retains the default routes while `mwan-daemon` restarts, because both BGP sessions use Graceful Restart (RFC 4724).

```text
router id 10.0.0.2;

protocol device {}

protocol kernel {
  ipv4 { import none; export all; };
}

protocol kernel {
  ipv6 { import none; export all; };
}

protocol bgp bf2_v4 {
  local 10.0.0.2 as 65000;
  neighbor 10.0.0.1 as 65000;
  direct;
  graceful restart aware;
  ipv4 { import all; export none; };
}

protocol bgp bf2_v6 {
  local fd00:10::2 as 65000;
  neighbor fd00:10::1 as 65000;
  direct;
  graceful restart aware;
  ipv6 { import all; export none; };
}
```
