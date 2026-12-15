# The AgentSafe runtime as one image, built from the repository root as the
# build context:
#
#   docker build -f packages/agentsafe/Dockerfile -t agentsafe .
#
# The entrypoint is the `agentsafe` command. With no argument it runs the
# gateway (`proxy`), which takes its configuration from AGENTSAFE_* and
# DECIONIS_* variables or /etc/agentsafe/agentsafe.yaml; `serve` runs the
# trusted executor as before, and the deployment kit says so explicitly.
#
#   docker run -p 8080:8080 \
#     -e DECIONIS_API_KEY_FILE=/var/run/agent-safe/secrets/decionis-api-key \
#     -e DECIONIS_TENANT_ID=... -e AGENTSAFE_UPSTREAM=http://host.docker.internal:3000 \
#     -e AGENTSAFE_UPSTREAM_INSECURE=true -e AGENTSAFE_LISTEN=:8080 \
#     -v ./secrets:/var/run/agent-safe/secrets:ro ghcr.io/decionis/agentsafe:<version>
#
# The image holds no configuration and no credential. Every address, name,
# token and key is supplied at run time, and the process refuses to start
# with one missing, naming the variable and never its value. NODE_ENV is
# production, so the demo authority, the loopback doubles, plain HTTP to the
# authority, development posture and secrets in the environment are refused
# here; a key is a mounted file.
#
# The runtime is distroless: no shell, no package manager, a non-root user
# (65532), and node under its permission model, allowed to read the
# application, /etc/agentsafe and the secret mounts, to write only the
# journal directory, and to spawn nothing. The executor verifies that
# posture at start and refuses to run without it.

ARG NODE_BASE_IMAGE=public.ecr.aws/docker/library/node:22-alpine@sha256:b6f26b36c8ff49624cfdac716b8ea1138d606df02586a77d364bb5536a634f85
ARG RUNTIME_BASE_IMAGE=gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e
ARG INIT_BASE_IMAGE=public.ecr.aws/docker/library/alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8

# The install and the build run on the builder's own platform whatever the
# target: the runtime is JavaScript with no native addon, so the output is the
# same bytes for both architectures, and emulating an arm64 install under QEMU
# on an amd64 runner is where the release job once hung for thirty minutes.
# Only the runtime and init stages below are per platform.
FROM --platform=$BUILDPLATFORM ${NODE_BASE_IMAGE} AS base
RUN corepack enable && corepack prepare pnpm@9.15.3 --activate
WORKDIR /app

FROM base AS builder
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
# Every workspace manifest: pnpm resolves the whole graph before it installs
# anything, so the frozen install needs each importer the lockfile names.
COPY packages/agentsafe/package.json ./packages/agentsafe/
COPY packages/pipeline/package.json ./packages/pipeline/
COPY examples/basic-agent/package.json ./examples/basic-agent/
COPY examples/changed-conditions-demo/package.json ./examples/changed-conditions-demo/
COPY examples/crm-outreach-demo/package.json ./examples/crm-outreach-demo/
COPY examples/github-deploy-agent/package.json ./examples/github-deploy-agent/
COPY examples/golden-adversarial-demo/package.json ./examples/golden-adversarial-demo/
COPY examples/govern-tool-demo/package.json ./examples/govern-tool-demo/
COPY examples/infra-scale-demo/package.json ./examples/infra-scale-demo/
COPY examples/local-escalation/package.json ./examples/local-escalation/
COPY examples/mcp-tool-gate/package.json ./examples/mcp-tool-gate/
COPY examples/presence-live-approval/package.json ./examples/presence-live-approval/
COPY examples/presence-managed-approval/package.json ./examples/presence-managed-approval/
COPY examples/procurement-agent/package.json ./examples/procurement-agent/
COPY examples/python/package.json ./examples/python/
COPY examples/shopify-refund-agent/package.json ./examples/shopify-refund-agent/
COPY examples/staged-change-demo/package.json ./examples/staged-change-demo/
COPY examples/trusted-executor/package.json ./examples/trusted-executor/
COPY examples/whisper-boundary-demo/package.json ./examples/whisper-boundary-demo/
COPY tests/integration/contract/package.json ./tests/integration/contract/
RUN pnpm install --frozen-lockfile --ignore-scripts \
  --filter @decionis/agentsafe...

COPY tsconfig.json ./
COPY scripts/CleanBuildOutput.mjs ./scripts/
COPY packages/pipeline ./packages/pipeline
COPY packages/agentsafe ./packages/agentsafe
RUN pnpm --filter @decionis/agent-safe-pipeline build \
  && pnpm --filter @decionis/agentsafe build \
  && pnpm deploy --filter @decionis/agentsafe --prod /app/deploy

# The interception init: the one image in this file that is not the runtime.
# It holds iptables and packaging/intercept/Redirect.sh, runs once as root
# with CAP_NET_ADMIN in the workload's network namespace to redirect its
# outbound 80 and 443 into the interceptor's listeners, and exits; it is
# published as the `<version>-init` tag beside the runtime. It carries no
# AgentSafe code and needs none: the decision of where a connection goes is
# the interceptor's, made from the bytes; the init only sends them its way.
#
#   docker build -f packages/agentsafe/Dockerfile --target init -t agentsafe-init .
FROM ${INIT_BASE_IMAGE} AS init
LABEL org.opencontainers.image.source="https://github.com/decionis/agent-safe-pipeline" \
      org.opencontainers.image.title="AgentSafe interception init" \
      org.opencontainers.image.description="Redirects a workload's outbound HTTP and TLS into the AgentSafe interceptor, once, then exits." \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apk add --no-cache iptables ip6tables
COPY packaging/intercept/Redirect.sh /usr/local/bin/agentsafe-redirect
ENTRYPOINT ["/usr/local/bin/agentsafe-redirect"]

# The runtime has no shell, no package manager and no workspace. The base
# image's entrypoint is node itself and its user is `nonroot` (65532); the
# manifest keeps the root filesystem read-only and drops every capability.
FROM ${RUNTIME_BASE_IMAGE} AS runner
LABEL org.opencontainers.image.source="https://github.com/decionis/agent-safe-pipeline" \
      org.opencontainers.image.title="AgentSafe" \
      org.opencontainers.image.description="Execution-authority gateway and trusted executor: a consequential action in, a verdict from Decionis, one execution on a claimed single-use grant, chained evidence of each." \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
ENV NODE_ENV=production
# The surface a hosted call names beside the version: this image. The chart
# overrides it with `kubernetes`; nothing about the host is derived from it.
ENV AGENTSAFE_SURFACE=docker
# What this image is, for a policy that reasons about the software proposing
# an action. Docker and OCI tooling remain the authority for all of it: these
# are slots an operator's `docker run`, compose file or manifest fills, and
# what AgentSafe reports from them is `supplied` and never `verified`. No
# socket is opened and no label is read as provenance, because a label is not
# one. See docs/authority/workload-provenance.md.
ENV AGENTSAFE_WORKLOAD_IMAGE="" \
    AGENTSAFE_WORKLOAD_DIGEST="" \
    AGENTSAFE_WORKLOAD_PUBLISHER=""
COPY --from=builder /app/deploy ./
# The gateway listens on 8080 in plain HTTP behind the platform's TLS; the
# executor's listener is TLS on 8443 with its certificate and key mounted.
EXPOSE 8080 8443
# Node's permission model: read the application, /etc/agentsafe and the
# mounts under /var/run/agent-safe, read and write /var/lib/agent-safe (the
# evidence chains' journal: a checkpoint is written to a temporary file and
# renamed over the head, and a restart reads the head back), and never a
# child process, a worker, or an addon. One path per flag. The entrypoint is
# the command; the default argument is the gateway.
ENTRYPOINT ["/nodejs/bin/node", "--permission", \
     "--allow-fs-read=/app", "--allow-fs-read=/app/*", \
     "--allow-fs-read=/etc/agentsafe", "--allow-fs-read=/etc/agentsafe/*", \
     "--allow-fs-read=/var/run/agent-safe", "--allow-fs-read=/var/run/agent-safe/*", \
     "--allow-fs-read=/var/lib/agent-safe", "--allow-fs-read=/var/lib/agent-safe/*", \
     "--allow-fs-write=/var/lib/agent-safe", "--allow-fs-write=/var/lib/agent-safe/*", \
     "/app/dist/Cli.js"]
CMD ["proxy"]
