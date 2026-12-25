# Control-plane-only image for ua-rust.
#
# The runtime image holds the `ua` binary, CA certificates, curl (health
# check) and tini, and nothing else: no git, no coding-agent harnesses, no
# language toolchains. Inside this container dispatch, `run_cmd` of
# development tools, git worktrees and stdio MCP servers are not expected to
# work. Run the hub here for its API, MCP endpoint, UI, tasks, memory and
# approvals, and run executors (harnesses, builds) on other hosts, as nodes.
#
# The image sets UA_BIND=0.0.0.0:8765 so the port is reachable from outside
# the container. A plain `docker run -p 8765:8765` therefore publishes the hub
# on every host interface. Publish it on loopback only,
# `-p 127.0.0.1:8765:8765` (compose.yaml does), and put a TLS reverse proxy
# in front for remote access.
#
# UA_HOME is /var/lib/ua-rust; the workspace defaults to its sibling
# /var/lib/ua-rust-workspace, outside UA_HOME, and is a volume of its own.
# Verified local embedding models are loaded offline from
# $UA_HOME/models/<slug>/<revision>/ (never downloaded at runtime).

# The exact Rust release CI builds with, as X.Y.Z, never a floating X.Y tag
# (scripts/check-rust-version.py compares them; raise them together, see
# CONTRIBUTING.md). Cargo 1.88 refuses the workspace: crates/ua-cli turns off
# `default-features` of a workspace dependency, which older Cargo rejects.
#
# Debian 13 (trixie) for both stages: the prebuilt ONNX Runtime the default
# `embeddings` feature links needs glibc 2.38 and GCC 13's libstdc++, which
# Debian 12 (bookworm) does not have.
FROM rust:1.100.1-trixie AS builder

ARG UA_FEATURES=embeddings
WORKDIR /src
COPY . .

RUN cargo build --release --locked -p ua-cli --features "${UA_FEATURES}"

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 ua \
    && useradd --system --uid 10001 --gid ua --home-dir /var/lib/ua-rust --create-home ua \
    && chmod 0700 /var/lib/ua-rust \
    && install -d -m 0700 -o ua -g ua /var/lib/ua-rust/models \
    && install -d -m 0700 -o ua -g ua /var/lib/ua-rust-workspace

COPY --from=builder /src/target/release/ua /usr/local/bin/ua

ENV UA_HOME=/var/lib/ua-rust \
    UA_BIND=0.0.0.0:8765

VOLUME ["/var/lib/ua-rust", "/var/lib/ua-rust-workspace"]
EXPOSE 8765

USER ua
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8765/healthz"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/ua"]
CMD ["serve"]
