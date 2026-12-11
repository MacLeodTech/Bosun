# Install and quick start

Pick one: a release binary, a container (Docker or Podman), or a build from source. All three run the same engine.
The first run prints a one-time setup code; you use it to create the admin account.

## A release binary

Each release on [GitHub](https://github.com/MacLeodTech/Bosun/releases) has an archive per platform:
`bosun-vX.Y.Z-TARGET.tar.gz` (Linux and macOS) or `.zip` (Windows), where `TARGET` is one of
`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-pc-windows-msvc` or `aarch64-pc-windows-msvc`. Each archive holds the `bosun` binary, the licence and
`bosun.toml.example`.

### The install script

Each release also carries `install.sh` (Linux and macOS) and `install.ps1` (Windows). Download it, read it, then run
it; do not pipe it into a shell. It asks first, downloads the archive for your machine, refuses to go on unless the
SHA-256 matches `SHA256SUMS`, checks the cosign signature if `cosign` is installed, and copies `bosun` to
`~/.local/bin` (Linux, macOS) or `%LOCALAPPDATA%\Programs\Bosun` (Windows). It needs no sudo or administrator rights.

```sh
sh install.sh --version vX.Y.Z      # or leave --version out for the latest release
```

`install.ps1` was run on a real Windows 11 machine for v0.4.0 (checksum verified, installed to
`%LOCALAPPDATA%\Programs\Bosun`, added to the user PATH). Open a new terminal afterwards: a shell that was already
running does not see the new PATH entry. `setup.sh` and `setup.ps1` are for building from
source: they report what is missing (Rust, a C toolchain, Node) and install it only if you agree; add `--check`
(`-Check` on Windows) to report only.

### By hand

Check the download first; see [Verifying a release](../releases-verify.md). Then:

```sh
tar -xzf bosun-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz
cd bosun-vX.Y.Z-x86_64-unknown-linux-gnu
./bosun serve
```

On Windows, unzip and run `bosun.exe serve`. The binary needs no system libraries. macOS binaries are built and
started once in the release workflow but are otherwise not tested in CI.

`bosun serve` starts the proxy on `127.0.0.1:8080` and the UI and API on loopback. It prints a link with the setup
code. Open it and create the admin account.

## Docker

The image is `ghcr.io/macleodtech/bosun` (amd64 and arm64, signed). From a checkout of the repository, or with
[`compose.example.yaml`](../../compose.example.yaml) copied out of it:

```sh
docker compose -f compose.example.yaml up -d
docker compose -f compose.example.yaml logs bosun    # the setup link
```

Both ports are published on `127.0.0.1` only, the data lives in a named volume, and the container runs read-only
with all capabilities dropped. Rootless Docker uses the same file. Details, bind mounts and networking are in
[Containers](../containers.md).

## Podman

```sh
podman run -d --name bosun --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v bosun-data:/data:U -p 127.0.0.1:8080:8080 -p 127.0.0.1:8090:8090 \
  ghcr.io/macleodtech/bosun:latest
podman logs bosun | grep "setup code"
```

This works rootful and rootless. For a service that starts at login and updates itself, use the Quadlet unit in
[`deploy/podman/`](../../deploy/podman); [Containers](../containers.md) has the steps.

## From source

You need Rust (rustup reads the pinned toolchain), Node and npm. The web UI is built first so the binary embeds it:

```sh
npm --prefix web ci && npm --prefix web run build
cargo build --release -p bosun
./target/release/bosun serve
```

`scripts/bosun.sh help` wraps these steps. The full list of prerequisites is in the
[README](../../README.md).

## Quick start

1. Run one of the above and open the setup link it prints (the UI is on `http://127.0.0.1:8090/`). In a container
   without a terminal, set `BOSUN_ADMIN_USER` and `BOSUN_ADMIN_PASSWORD_FILE` instead; see
   [Containers](../containers.md).
2. Create the admin account. Turning on a second factor is offered in the account settings.
3. Use **Open browser** in the header. It starts Chromium or Chrome with its own profile, already using the proxy and
   trusting Bosun's CA, so nothing needs installing. The Browser row on the same page shows which browser is used;
   with none installed, an admin can download Chrome for Testing there (or run `bosun install-browser`), and it
   offers an update when a newer one is pinned in this version of Bosun. For a command-line tool or script, use `bosun run -- <command>`. To use your own browser or a device, see
   [Configuring the proxy and installing the CA](proxy-and-ca.md), which lists the ways in from the least invasive.
4. Add the site you are allowed to test to the scope (**Target**). Active tools send only to in-scope targets.
5. Browse the site. Requests appear in the history; send one to the Repeater, or set up interception.
6. Run `bosun doctor` to check permissions, keys, CA trust and what is exposed.

If you run it anywhere other than your own machine, read [HTTPS for the web UI](../ui-tls.md) first.
