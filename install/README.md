# MWAN Host Provisioning

This directory stores static systemd unit files, kernel sysctl settings, NetworkManager drop-in files, and sysrepo access control policy for an MWAN gateway host. `goodkind.io/mwan/install` embeds those files without external dependencies for OpenTofu providers and systemd integration tests.

## Embedded assets

This table maps each embedded asset to its host destination and role.

Embedded host assets:

| File | Host destination | Role |
| --- | --- | --- |
| `mwan-daemon.service` | `/etc/systemd/system/mwan-daemon.service` | Runs `/usr/local/bin/mwan-daemon run` as the unified gateway daemon. |
| `mwan-link-setup.service` | `/etc/systemd/system/mwan-link-setup.service` | Runs `/usr/local/bin/mwan-daemon link-setup` during early boot before `systemd-udev-trigger.service` and `systemd-networkd.service`. |
| `rousette.service` | `/etc/systemd/system/rousette.service` | Runs the Rousette RESTCONF server on `::1:10080`. |
| `nghttpx-wanconfig.service` | `/etc/systemd/system/nghttpx-wanconfig.service` | Proxies external management HTTPS requests to `rousette.service`. |
| `99-quiet-console.conf` | `/etc/sysctl.d/99-quiet-console.conf` | Limits kernel console printk rate and silences invalid conntrack logs. |
| `41-mwan-sf.conf` | `/etc/NetworkManager/conf.d/41-mwan-sf.conf` | Prevents NetworkManager from managing `mlx5_core.sf` BlueField subfunctions owned by OVS and `mwan-daemon`. |
| `nacm-anonymous.xml` | `/etc/sysrepo-nacm-anonymous.xml` | Grants anonymous read access and denies anonymous writes in `ietf-netconf-acm`. |

## Manual host provisioning

Run these steps on a Linux gateway host with `systemd`, `sysrepoctl`, `sysrepocfg`, and the `sysrepo` system group already installed.

### 1. Install the binaries

Copy the compiled Linux binaries onto the host and set executable permissions:

```sh
sudo install -m 0755 mwan-daemon /usr/local/bin/mwan-daemon
sudo install -m 0755 mwan-cli /usr/local/bin/mwan-cli
```

### 2. Install systemd units, sysctl configuration, and NetworkManager drop-in

Copy the four systemd units into `/etc/systemd/system`, the sysctl drop-in into `/etc/sysctl.d`, and the NetworkManager drop-in into `/etc/NetworkManager/conf.d`:

```sh
sudo install -m 0644 \
  mwan-daemon.service \
  mwan-link-setup.service \
  rousette.service \
  nghttpx-wanconfig.service \
  /etc/systemd/system/

sudo install -m 0644 99-quiet-console.conf /etc/sysctl.d/99-quiet-console.conf
sudo install -D -m 0644 41-mwan-sf.conf /etc/NetworkManager/conf.d/41-mwan-sf.conf
sudo systemctl daemon-reload
sudo systemctl restart systemd-sysctl.service
```

If NetworkManager is active on the host, reload it with `sudo systemctl reload NetworkManager.service` so it stops managing `mlx5_core.sf` subfunctions.

### 3. Install YANG modules and import the NACM policy

[daemon/yangpub/schema/schema.go](../daemon/yangpub/schema/schema.go) defines the full installation order. It installs seven standard IETF YANG modules and enables four `ietf-nat` features (`basic-nat44`, `napt44`, `dst-nat`, `nptv6`) before installing `goodkind-mwan-steering.yang`. Install those YANG modules into sysrepo with `sysrepoctl`, copy `nacm-anonymous.xml` into `/etc/sysrepo-nacm-anonymous.xml`, and import the policy into both the `startup` and `running` datastores:

```sh
sudo sysrepoctl --install /path/to/goodkind-mwan-steering.yang --permissions 0660 --group sysrepo
sudo install -m 0644 nacm-anonymous.xml /etc/sysrepo-nacm-anonymous.xml
sudo sysrepocfg --import=/etc/sysrepo-nacm-anonymous.xml --datastore startup --module ietf-netconf-acm --format xml
sudo sysrepocfg --import=/etc/sysrepo-nacm-anonymous.xml --datastore running --module ietf-netconf-acm --format xml
```

### 4. Enable and start gateway services

Enable and start the early-boot link setup unit, the unified gateway daemon, and the RESTCONF management services:

```sh
sudo systemctl enable --now mwan-link-setup.service
sudo systemctl enable --now mwan-daemon.service
sudo systemctl enable --now rousette.service nghttpx-wanconfig.service
```

### 5. Verify live gateway state

Inspect daemon health, interface state, and forwarding state with `mwan-cli`:

```sh
mwan-cli status
mwan-cli forwarding
```

Check `systemctl status mwan-daemon.service` and `journalctl -u mwan-daemon.service` if either command reports a connection error or unhealthy state.

### 6. Configure BGP Graceful Restart on internal peers

Because `mwan-daemon` runs the internal GoBGP speaker in the same process as the interface controller, configure BGP Graceful Restart (RFC 4724) on every internal BGP peer:

- BGP Graceful Restart keeps announced default routes active on internal peers while `mwan-daemon` restarts cleanly for upgrades or configuration changes.
- BGP session timers detect gateway crashes or host freezes and expire stale routes when the session does not return.

## Declarative provisioning with OpenTofu

`terraform-provider-mwan` imports `goodkind.io/mwan/install` directly so declarative host provisioning applies identical files, unit states, and sysrepo imports to the manual procedure above.

1. Call `install.For(install.RoleWAN)` to retrieve the ordered `Files`, `Enable`, `Schema`, and `NotOwned` definitions.
2. Call `install.Read(file.Embedded)` for each entry in `Spec.Files` and write the bytes to `file.Dest` with `install.FileMode` (`0644`).
3. Call `install.NACMPolicy()` and `spec.SysrepoImports(policy)` to apply `ietf-netconf-acm` to `install.DatastoreStartup` followed by `install.DatastoreRunning`.
4. Call `spec.Units()` to reconcile enabled and active systemd states for `mwan-daemon.service`, `mwan-link-setup.service`, `rousette.service`, `nghttpx-wanconfig.service`, and `systemd-sysctl.service`.
