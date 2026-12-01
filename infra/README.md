# ScopeGuard Sandbox Infrastructure

This directory contains OS- and container-level network isolation primitives
that make the pinned IPs from `@scope-guard/gate` and `@scope-guard/egress-proxy`
binding at the kernel level:

- `sandbox/net-isolate.sh`: Wraps a runner process in a fresh Linux network
  namespace (`unshare --user --map-root-user --net`), removing all external
  network interfaces and routes. Combine with a Unix domain socket for
  broker/proxy IPC so the child process has zero direct IP egress.
- `docker/runner.Dockerfile`: Minimal non-root container image for isolated
  tool execution.
- `docker/egress-iptables.sh`: Default-deny `OUTPUT` `iptables` policy for
  container sandboxes, allowing only loopback traffic to the egress proxy and
  gate broker ports.
