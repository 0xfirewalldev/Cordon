# syntax=docker/dockerfile:1
#
# Cordon web app (Next.js + in-process gate / egress proxy / audit log).
# Build context is the repo root (npm workspaces):
#   docker build -t cordon .
#
# This is NOT the sandbox runner image; see infra/docker/runner.Dockerfile.

ARG NODE_VERSION=24

# ---- build -----------------------------------------------------------------
FROM node:${NODE_VERSION}-slim AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY . .
RUN npm ci --no-audit --no-fund \
 && npm --workspace=@scope-guard/web run build \
 && npm prune --omit=dev --no-audit --no-fund

# ---- runtime ---------------------------------------------------------------
FROM node:${NODE_VERSION}-slim AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    SCOPE_GUARD_DB_PATH=/data/scope-guard.db \
    SCOPE_GUARD_CHECKPOINT_PATH=/anchor/checkpoints.jsonl

WORKDIR /app
COPY --from=build --chown=root:root /app /app

# Writable state lives only in these two volumes. The audit DB and the signed
# checkpoint anchor are kept on separate mounts on purpose.
RUN mkdir -p /data /anchor && chown node:node /data /anchor
VOLUME ["/data", "/anchor"]

USER node
WORKDIR /app/apps/web
EXPOSE 3000

# Sends the first allowed Host so the host allowlist doesn't reject the probe.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "const h=(process.env.SCOPE_GUARD_ALLOWED_HOSTS||'localhost:3000').split(',')[0].trim();require('http').get({host:'127.0.0.1',port:3000,path:'/',headers:{host:h}},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"

CMD ["../../node_modules/.bin/next", "start", "-H", "0.0.0.0", "-p", "3000"]