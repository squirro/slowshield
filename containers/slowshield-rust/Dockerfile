# SlowShield's Rust version, while it is being ported (https://github.com/squirro/slowshield/issues/112).
#
# Golden rule, as in containers/slowshield/Dockerfile: every stage is Amazon Linux 2023 (pinned by digest) or
# `scratch` holding AL2023 RPMs.
#
#   docker buildx build --file containers/slowshield-rust/Dockerfile -t slowshield-rust:dev .

ARG AL2023=public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:e21d9648cbc2158506b0f7568656266afcdc76d9cc2d122b4161ac5f3c549f89

# ---- rootfs: glibc, CA bundle, tzdata, os-release, user 65532; no shell, no package manager -----
FROM ${AL2023} AS rootfs
COPY containers/rootfs/build-rootfs.sh /usr/local/bin/build-rootfs.sh
RUN /usr/local/bin/build-rootfs.sh

FROM ${AL2023} AS toolchain
RUN dnf -y -q install --setopt=install_weak_deps=False gcc rust cargo binutils \
 && dnf -q clean all && rm -rf /var/cache/dnf
WORKDIR /build/rust

# ---- deps: compiled once per Cargo.lock, so a source change rebuilds only SlowShield ----------------
FROM toolchain AS deps
COPY rust/Cargo.toml rust/Cargo.lock ./
RUN mkdir src && touch src/lib.rs && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked && rm -r src

FROM deps AS app
COPY src/slowshield/db/migrations /build/src/slowshield/db/migrations
COPY rust/src ./src
# Newer than the placeholders above, whatever the files' own times are.
RUN touch src/lib.rs src/main.rs && cargo build --release --locked && ./target/release/slowshield version

FROM scratch
COPY --from=rootfs /rootfs/ /
COPY --from=app /build/rust/target/release/slowshield /usr/bin/slowshield
# glibc malloc: two arenas instead of one per thread, and blocks of 128 KiB or more returned to the OS when freed.
ENV PATH=/usr/bin \
    LANG=C.UTF-8 \
    MALLOC_ARENA_MAX=2 \
    MALLOC_MMAP_THRESHOLD_=131072 \
    MALLOC_TRIM_THRESHOLD_=131072 \
    SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt \
    SLOWSHIELD_DATA_DIR=/data \
    SLOWSHIELD_BIND=0.0.0.0:8080
USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["slowshield", "healthcheck"]
ENTRYPOINT ["slowshield"]
CMD ["serve"]
