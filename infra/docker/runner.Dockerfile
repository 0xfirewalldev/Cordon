FROM node:26-slim

# Minimal non-root runtime for sandboxed Cordon tool execution.
RUN useradd --create-home --shell /bin/sh runner \
  && apt-get update \
  && apt-get install -y --no-install-recommends iptables iproute2 util-linux \
  && rm -rf /var/lib/apt/lists/*

COPY egress-iptables.sh /usr/local/bin/egress-iptables.sh
RUN chmod 0755 /usr/local/bin/egress-iptables.sh

WORKDIR /sandbox
USER runner

# Expected to be run with `--network=none` (using a mounted Unix socket for
# broker/proxy IPC) or with `--cap-add=NET_ADMIN` running `/usr/local/bin/egress-iptables.sh`
# at init before dropping to `runner`.
ENTRYPOINT ["/bin/sh"]
