# Supply-chain note: base images use pinned minor tags for local reproducibility;
# pin immutable @sha256:... image digests for production releases.
FROM rust:1.100.0-bookworm AS build
WORKDIR /src
ARG TARGETARCH
RUN --mount=type=cache,id=ochain-debs-bookworm-${TARGETARCH},target=/var/cache/apt/archives \
    --mount=type=cache,id=ochain-apt-bookworm-${TARGETARCH},target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean && apt-get update && \
    apt-get install -y --no-install-recommends clang libclang-dev cmake protobuf-compiler
COPY rust-toolchain.toml ./
COPY scripts/ scripts/
RUN --mount=type=cache,target=/root/.cache/ochain,sharing=locked \
    set -eu; . ./scripts/pins.sh; \
    test "$(rustc --version | cut -d' ' -f2)" = "$RUST_TOOLCHAIN"; \
    mkdir -p .tools/reth-src; \
    archive="/root/.cache/ochain/$RETH_SHA256.tar.gz"; \
    if ! echo "$RETH_SHA256  $archive" | sha256sum -c --status 2>/dev/null; then \
        tmp="$archive.tmp.$$"; \
        trap 'rm -f "$tmp"' EXIT; \
        curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "https://codeload.github.com/paradigmxyz/reth/tar.gz/$RETH_COMMIT" -o "$tmp"; \
        echo "$RETH_SHA256  $tmp" | sha256sum -c -; \
        mv "$tmp" "$archive"; \
        trap - EXIT; \
    fi; \
    echo "$RETH_SHA256  $archive" | sha256sum -c -; \
    tar -xzf "$archive" --strip-components=1 -C .tools/reth-src; \
    echo "$RETH_COMMIT" > .tools/reth-src/.ochain-source-pin; \
    ./scripts/verify-reth.sh .tools/reth-src
COPY .cargo/ .cargo/
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY contracts/protocol-constants.json contracts/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release --bin ochain-node && install target/release/ochain-node /usr/local/bin/ochain-node

# Supply-chain note: pin immutable @sha256:... image digest for production releases.
FROM node:24-bookworm AS bridge
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_0=ssh://git@github.com/ \
    npm_config_nodedir=/usr/local npm ci --omit=dev --no-audit --no-fund
COPY obyte-bridge/ obyte-bridge/
COPY contracts/ contracts/
RUN install -d -o node -g node /var/lib/obyte /var/lib/ochain && \
    install -d -m 0700 -o node -g node /var/lib/ochain-secrets
USER node
CMD ["node", "obyte-bridge/bin/obyte-bridge.cjs"]

FROM bridge AS runtime
COPY --from=build /usr/local/bin/ochain-node /usr/local/bin/
COPY deploy/local/init.cjs deploy/local/init.cjs
ENTRYPOINT ["ochain-node"]
CMD ["--help"]
