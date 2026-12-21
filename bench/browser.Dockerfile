# The Bosun scanner with a headless Chromium, for the targets that need a browser crawl (single-page apps, DOM XSS).
# Bench only. The browser runs as a non-root user with its own sandbox on, under deploy/seccomp/bosun-browser.json
# (see docs/threat-model.md); the scanned application is a container on the bench network, never a public site.
#   docker build -f bench/browser.Dockerfile -t bosun-bench-browser:local --build-arg BOSUN_IMAGE=bosun:local .
ARG BOSUN_IMAGE=bosun:local
FROM ${BOSUN_IMAGE} AS bosun

FROM docker.io/library/debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=bosun /usr/local/bin/bosun /usr/local/bin/bosun
ENV BOSUN_BROWSER=/usr/bin/chromium BOSUN_DATA_DIR=/tmp/bosun-data HOME=/tmp
RUN useradd --system --uid 10001 --no-create-home bench
USER 10001
ENTRYPOINT ["/usr/local/bin/bosun"]
