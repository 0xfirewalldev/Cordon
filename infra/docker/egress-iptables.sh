#!/usr/bin/env sh
set -eu

# Default-deny outbound firewall for container-based runner sandboxes where
# loopback TCP is used to reach the host-side egress proxy.
# Requires NET_ADMIN capability at container init before dropping privileges.

PROXY_PORT="${SCOPE_GUARD_PROXY_PORT:-8080}"
BROKER_PORT="${SCOPE_GUARD_BROKER_PORT:-8081}"

iptables -P OUTPUT DROP
iptables -F OUTPUT

# Allow established/related and loopback IPv4 traffic to the proxy and broker only.
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -o lo -p tcp --dport "$PROXY_PORT" -j ACCEPT
iptables -A OUTPUT -o lo -p tcp --dport "$BROKER_PORT" -j ACCEPT

# Reject everything else immediately rather than hanging on timeouts.
iptables -A OUTPUT -j REJECT --reject-with icmp-port-unreachable

if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -P OUTPUT DROP
  ip6tables -F OUTPUT

  ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip6tables -A OUTPUT -o lo -p tcp --dport "$PROXY_PORT" -j ACCEPT
  ip6tables -A OUTPUT -o lo -p tcp --dport "$BROKER_PORT" -j ACCEPT
  ip6tables -A OUTPUT -j REJECT --reject-with icmp6-port-unreachable
fi
