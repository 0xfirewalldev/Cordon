#!/usr/bin/env bash
set -euo pipefail

# Runs a command inside an isolated Linux network namespace with no external
# interfaces and no default route (loopback-only or completely isolated).
#
# When combined with a Unix domain socket for the broker/proxy bridge, the
# sandboxed process has zero direct internet or LAN egress at the kernel level.

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <command> [args...]" >&2
  exit 64
fi

exec unshare --user --map-root-user --net -- "$@"
