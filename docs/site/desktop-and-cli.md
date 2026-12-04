# The desktop apps and the CLI

Every front end is a client of the same engine and API; none has a private back door. See
[Architecture](../architecture.md).

## The web UI

Served by `bosun serve` on loopback (default `http://127.0.0.1:8090/`). It needs an account even on localhost. To
reach it from another machine, put TLS in front of it: [HTTPS for the web UI](../ui-tls.md).

## The desktop app

`bosun-desktop` is a Tauri 2 shell that starts the engine as a child process (`bosun serve --embedded`), signs in
with a single-use ticket and shows the same UI in a native window. The data key is kept in the operating system's
keychain by default.

Releases carry unsigned installers: `bosun-desktop-<version>-<target>` with `.AppImage`, `.deb` and `.rpm` for Linux,
`.dmg` for macOS and `-setup.exe` for Windows. They are not code-signed yet, so Windows SmartScreen and macOS
Gatekeeper warn on first start; check the download against `SHA256SUMS` and its cosign bundle
([Verifying a release](../releases-verify.md)). Only one window runs at a time (a second launch brings it forward).
There is no automatic update yet; signing and updates are tracked as WP-22 in the [roadmap](../../roadmap.md).
Build it yourself:

```sh
npm --prefix web ci && npm --prefix web run build
cargo build --release -p bosun -p bosun-desktop
```

The app starts the `bosun` binary next to it (or `BOSUN_BIN`), so build both.

It is not a default workspace member because it needs the platform webview: WebKitGTK 4.1 on Linux (Debian and
Ubuntu packages `libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev`;
`scripts/bosun.sh deps` also knows dnf and pacman), the WebView2 runtime on Windows, nothing extra on macOS. Only
the Linux build is exercised in CI.

## The CLI

`bosun` is both the engine and a command-line client. Run `bosun --help`, or `bosun SUBCOMMAND --help`. Shell
completions come from `bosun completions SHELL` and man pages from `bosun man --out DIR`.

| Command | What it does |
| --- | --- |
| `bosun serve` | Run the proxy and the UI and API. `--project NAME`, `--proxy ADDR`, `--listen ADDR`, `--no-ui` (record only) |
| `bosun doctor` | Check the install: permissions, keys, CA trust, exposure |
| `bosun ca export`, `ca info`, `ca rotate` | The CA certificate, its fingerprints and expiry; replace it |
| `bosun user ...`, `bosun token ...` | Accounts, roles and API tokens |
| `bosun project list`, `create`, `rename`, `delete`, `export`, `import`, `backup`, `decrypt` | Projects in the data directory (refused while a running Bosun has the project) |
| `bosun audit` | The audit log |
| `bosun login --server URL`, `bosun status` | Sign in to an engine and keep an API token in a profile |
| `bosun repeater send TARGET [FILE]` | Send a raw request through the Repeater |
| `bosun scan URL` | Crawl and actively scan a site, for CI: see [Scanning from CI](../ci.md) |
| `bosun example-config` | An annotated configuration file |
| `bosun healthcheck` | Exit 0 when the UI and API listener answers (for containers) |

Configuration comes from `--config FILE` or `BOSUN_CONFIG`; the data directory from `--data-dir` or
`BOSUN_DATA_DIR`; the data key from `BOSUN_DATA_KEY` or `BOSUN_DATA_KEY_FILE`, else `<data>/data.key`.

### Portable mode: nothing installed, nothing left behind

`bosun` is one file. Run it with `--portable`, or put an empty file named `bosun.portable` beside it, and everything
Bosun keeps (configuration, projects, the CA, the downloaded browser, the browser profile, the data key and the
logins from `bosun login`) goes in a `bosun-data` folder beside the program. Nothing is written to your user profile
or the OS keychain, and no administrator rights are needed. The start-up line and `bosun doctor` say which mode is
active and where the state lives. Delete the folder, and the program, and nothing remains.

Which folder wins, first match first: `--data-dir` (or `data_dir` in the configuration file), `--portable`,
`BOSUN_DATA_DIR`, the `bosun.portable` file, the platform's per-user directory. If the program's folder is
read-only, Bosun says so and names `--data-dir`.

What portable mode does not cover: Bosun's own files only. A browser started by Open browser keeps its profile in the
`bosun-data` folder, but the operating system may still record that the program ran (recent files, prompt history,
antivirus scans), and a program you route through the proxy keeps its own settings where it always did. `data_key_store
= keychain` is refused in portable mode, since the key would then leave the folder.

To drive a remote engine, sign in once with `bosun login --server https://bosun.lab.example`; commands such as `status`,
`repeater` and `scan` then use that profile (or `$BOSUN_SERVER` and `$BOSUN_TOKEN`). Anything else is available
through the [API](../api-reference.md).
