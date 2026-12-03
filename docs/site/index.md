# Bosun documentation

Bosun is an intercepting proxy and web security testing toolkit: one engine with a web UI, a desktop app and a CLI,
all clients of the same authenticated API. Everything listens on loopback by default.

Start here:

- [Install and quick start](install.md): a release binary, Docker or Podman, and the first run.
- [Configuring the proxy and installing the CA](proxy-and-ca.md): point a browser or device at Bosun and trust its
  certificate authority safely.
- [The desktop apps and the CLI](desktop-and-cli.md): what each front end is, and the commands.

Coming from another tool:

- [Migrating from Burp and ZAP](../migration.md): concept mapping, importing HAR, Burp XML and API definitions, and
  what behaves differently.

Running it for a team or in CI:

- [Containers: Docker, Podman, Quadlet](../containers.md), and [HTTPS for the web UI](../ui-tls.md).
- [Verifying a release](../releases-verify.md).
- [Scanning from CI](../ci.md) with `bosun scan`.

Reference:

- [The API: rules and conventions](../api.md) and the [generated API reference](../api-reference.md).
- [Architecture](../architecture.md) and the [threat model](../threat-model.md).
- [Scanner benchmarks](../benchmarks.md) (method and results) and [Testing](../testing.md).

Pages for writing checks (WP-50) and plugins (WP-62) are added when those features ship. This site is built from the
`docs/` directory of the repository; to fix a page, edit the Markdown there.
