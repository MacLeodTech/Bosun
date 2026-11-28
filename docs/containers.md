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

## Checking the image

See [releases-verify.md](releases-verify.md).
