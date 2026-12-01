FROM node:26-slim

# Minimal non-root runtime for sandboxed ScopeGuard tool execution.
RUN useradd --create-home --shell /bin/sh runner \
  && apt-get update \
  && apt-get install -y --no-install-recommends iptables iproute2 util-linux \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /sandbox
USER runner

# Expected to be run with `--network=none` (using a mounted Unix socket for
# broker/proxy IPC) or with `egress-iptables.sh` dropping all non-proxy egress.
ENTRYPOINT ["/bin/sh"]
