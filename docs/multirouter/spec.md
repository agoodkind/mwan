# Multiple downstream routers over BGP

A MWAN gateway can serve multiple downstream routers on the same transit
network. `mwan-daemon` announces a default route only when configuration
enables it. When forwarding readiness is enabled, `mwan-daemon` also requires
the corresponding address family to be ready. Each router announces the LAN
prefixes it can serve.

## Peering and route selection

1. `mwan-daemon` accepts dynamic BGP neighbors within the configured IPv4 and
   IPv6 transit prefixes. It also supports static peers. A downstream router
   sets up its own iBGP session and announces only the prefixes it can serve.
2. The BGP speaker chooses the best path when multiple peers announce the same
   prefix. It accepts IPv4 and IPv6 unicast paths for route installation. It
   skips peer defaults, local announcements, and learned prefixes that match or
   cover a connected network.
3. When configuration specifies a learned route interface, `mwan-daemon`
   installs the chosen paths in the main table and configured WAN tables. It
   marks those routes with the kernel's BGP protocol number. Downstream routers
   can exchange traffic through the gateway using their learned LAN routes.

MWAN can announce an internal prefix while NPTv6 translates that prefix to the
configured external prefix. The translation uses an explicit internal and
external prefix pair. The provider delegation must supply the required prefix
length.

## Withdrawal and restart

`mwan-daemon` removes routes associated with a peer when that session drops. It
reapplies current best paths during reconciliation, including paths that
return with the same attributes after a peer reconnects. Stale route cleanup
waits for the startup grace period to expire.

When BGP graceful restart is active, `mwan-daemon` shuts down without
withdrawing its default announcements. A peer that supports graceful restart
can retain those routes during reconnection.
