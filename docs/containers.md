# Running Bosun in a container

The image is `ghcr.io/macleodtech/bosun` (amd64 and arm64, cosign-signed, with an SBOM). It runs as UID/GID 65532 on
a distroless base with no shell. The proxy listens on 8080 and the UI and API on 8090. The data lives in `/data`.

First run: the log prints a one-time setup code (`docker logs bosun | grep "setup code"`). To skip that, set
`BOSUN_ADMIN_USER` and `BOSUN_ADMIN_PASSWORD_FILE` (see `compose.example.yaml`).

## Docker (rootful)

```sh
docker compose -f compose.example.yaml up -d
```

`compose.example.yaml` publishes both ports on `127.0.0.1`, mounts a named volume, and sets `read_only`,
`cap_drop: [ALL]`, `no-new-privileges`, `mem_limit` and `pids_limit`. It uses only keys that `podman compose`
understands as well.

## Docker rootless

The same file works. Files in a named volume belong to the container user inside your user namespace, so nothing
needs a `chown`. A bind mount does: give the directory to the mapped UID with
`podman unshare chown 65532:65532 DIR` (Podman) or run the container with `--user "$(id -u):$(id -g)"` (Docker).

## Podman, rootful and rootless

```sh
podman run -d --name bosun --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v bosun-data:/data:U -p 127.0.0.1:8080:8080 -p 127.0.0.1:8090:8090 \
  ghcr.io/macleodtech/bosun:latest
```

- **Volume ownership.** `:U` chowns the volume to the container user. With a bind mount you can use
  `--userns=keep-id:uid=65532,gid=65532` instead.
- **SELinux.** Add `:Z` to a bind mount (`-v ./data:/data:Z`) so the container may use it.
- **Health check.** Podman keeps the image's `HEALTHCHECK` only for images in Docker format. The published image is
  one. If you build it yourself, use `podman build --format docker`, or set `--health-cmd` as the Quadlet unit does.
- **Short names.** The Dockerfile uses fully qualified names, so strict short-name policies do not prompt.

## systemd (Quadlet)

`deploy/podman/` holds a Quadlet unit and its volume for rootless Podman under systemd, with the same hardening,
a health check that restarts the container when it fails, and `AutoUpdate=registry`.

```sh
mkdir -p ~/.config/containers/systemd
cp deploy/podman/bosun.container deploy/podman/bosun-data.volume ~/.config/containers/systemd/
systemctl --user daemon-reload && systemctl --user start bosun
loginctl enable-linger "$USER"      # keep it running after you log out
podman auto-update                  # or enable podman-auto-update.timer
```

## Keeping the data key out of the volume

Create a secret and mount it. The same path works for Docker (compose secrets) and Podman:

```sh
printf '%s' "$(head -c 32 /dev/urandom | base64)" | podman secret create bosun_data_key -
podman run ... --secret bosun_data_key,type=mount,target=bosun_data_key \
  -e BOSUN_DATA_KEY_FILE=/run/secrets/bosun_data_key ...
```

## Networking

- **Client addresses are not reliable.** Docker's userland proxy and rootless Podman (`pasta`, `slirp4netns`) make
  clients look like they come from a private address, so `proxy.allow_clients` cannot be your only control. Publish
  on `127.0.0.1`, or turn on `[proxy.auth]` before publishing anywhere else.
- **Reaching a target on the host.** From inside the container use `host.docker.internal` (Docker; on Linux add
  `--add-host host.docker.internal:host-gateway`) or `host.containers.internal` (Podman). A private-address target
  also needs a scope rule with `allow_private`.
- **Behind a reverse proxy.** Terminate TLS in front of port 8090 only, and set `api.hosts`, `api.origins` and
  `api.secure_cookies` in the config to match. Never put the proxy port (8080) on the public internet.

## Lookout (the OAST server)

Lookout is a separate image, `ghcr.io/macleodtech/bosun-lookout` (recipe: `docker/lookout.Dockerfile`; the release
workflow does not publish it yet, so build it with `docker build -f docker/lookout.Dockerfile -t bosun-lookout .`).
Run it on a public machine, not next to the engine. It keeps nothing on disk apart from a read-only config, unless
you turn on ACME for the HTTPS certificate: then it needs one small volume for the certificate state (below).

1. Make a client key: `docker run --rm bosun-lookout keygen me`. Give the key to the client; the `[[client]]` block it
   prints goes in the config.
2. Copy `docker/lookout.toml.example` to `lookout.toml` and set `domain`, `public_ipv4` and the client.
3. Delegate the zone: at your DNS provider, add an NS record for `oast.example.com` pointing at a glue host that
   resolves to this machine's public address.
4. `docker compose -f compose.lookout.example.yaml up -d`, or the Quadlet unit `deploy/podman/lookout.container`.

Inside the container the listeners use unprivileged ports (DNS 5353, HTTP 8080, HTTPS 8443, SMTP 2525, API 8090) and
the compose file and the Quadlet unit publish them as 53, 80, 443 and 25. Rootless Docker and Podman cannot bind
those host ports unless `net.ipv4.ip_unprivileged_port_start` is lowered (or a firewall redirects them). The
polling API is published on `127.0.0.1` only: put a TLS reverse proxy in front for remote clients.

For HTTPS, either mount a certificate and key for `*.oast.example.com` and set `https_listen`, `tls_cert` and
`tls_key` (read at start-up), or let Lookout get the certificate itself. For that, publish `443:8443`, set
`https_listen`, add an `[acme]` table (see `docker/lookout.toml.example`: `directory`, `state_dir`, and
`terms_agreed = true`) and mount a writable volume at `state_dir` (`/var/lib/lookout` in the image, owned by the
nonroot user; the compose file and the Quadlet unit have the line, commented out). Lookout orders the wildcard
certificate with DNS-01, which it answers with its own DNS server, so the zone must already be delegated to it. It
renews 30 days before expiry and switches certificates without a restart. Try the CA's staging directory first. The
volume holds the account key, the certificate key, the certificate and `audit.log` (one JSON line per account or
certificate change), all mode 0600: back it up like any private key, and do not mount it anywhere else. If the volume
is lost Lookout simply orders again (mind the CA's rate limits).
`docs/threat-model.md` has Lookout's threat model, including its limits and rate limits.

## Checking the image

See [releases-verify.md](releases-verify.md).
