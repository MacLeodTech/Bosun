# syntax=docker/dockerfile:1
# Lookout, Bosun's OAST server: a separate image from the engine, built from the same workspace but with no web UI,
# no data volume and no secrets baked in. Runs as nonroot on a distroless base (no shell, no package manager).
# Build from the repository root:  docker build -f docker/lookout.Dockerfile -t bosun-lookout .
# Base images are pinned by digest (the same ones as the engine's Dockerfile); Dependabot/Renovate bumps them.

FROM docker.io/library/rust:1.100-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml clippy.toml LICENSE ./
COPY crates/ crates/
RUN cargo build --release --locked -p bosun-lookout \
 && install -D -m 0755 target/release/bosun-lookout /out/bosun-lookout \
 && install -d -m 0700 /out/state

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.title="Bosun Lookout" \
      org.opencontainers.image.description="Out-of-band (OAST) interaction server for Bosun: DNS, HTTP(S) and SMTP listeners" \
      org.opencontainers.image.source="https://github.com/MacLeodTech/Bosun" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/bosun-lookout /usr/local/bin/bosun-lookout
# Where ACME state goes (`acme.state_dir = "/var/lib/lookout"`): owned by the nonroot user, so a fresh named volume
# mounted here inherits it. Unused (and empty) without `[acme]`.
COPY --from=build --chown=65532:65532 /out/state /var/lib/lookout
ENV LOOKOUT_CONFIG=/etc/lookout/lookout.toml
USER 65532:65532
# The listeners stay on unprivileged ports inside the container; publish them as 53, 80, 443 and 25 on the host.
# 5353 DNS (UDP and TCP), 8080 HTTP, 8443 HTTPS, 2525 SMTP, 8090 polling API.
EXPOSE 5353/udp 5353/tcp 8080 8443 2525 8090
# Podman keeps HEALTHCHECK only in Docker-format images; compose and Quadlet can set it too.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/bosun-lookout", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/bosun-lookout"]
CMD ["serve"]
