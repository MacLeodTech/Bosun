# Configuring the proxy and installing the CA

## The proxy

`bosun serve` listens as an HTTP proxy on `127.0.0.1:8080`. Change it with `--proxy ADDR` or in the configuration
file (`--config FILE` or `BOSUN_CONFIG`; `bosun example-config` prints an annotated one, and
[`bosun.toml.example`](../../bosun.toml.example) is the same file in the repository). The proxy refuses to be an open
proxy: a client address that is not allowed gets nothing. To let other machines use it, widen `proxy.allow_clients`
and turn on `[proxy.auth]`, because client addresses behind a container's network are not a reliable control (see
[Containers](../containers.md)).

To use your own browser, set its HTTP and HTTPS proxy to `127.0.0.1` port `8080`, or better, use a separate browser
profile for testing so nothing else passes through Bosun. Bosun's own **Open browser** needs none of this.

Chaining to an upstream proxy, listener options and the memory budget are set in the configuration file; the
comments in the example explain each key.

## Reverse-proxy mode

A reverse listener sits in front of one server instead of acting as a proxy for a browser. Clients are pointed at
the listener as if it were the server (a hosts entry, a changed base URL), and every request goes to that one
upstream, whatever its request line or `Host` header says.

```sh
bosun serve --reverse-upstream https://app.example.test          # Host is rewritten to app.example.test
bosun serve --reverse-upstream http://10.0.0.5:8080 --reverse-keep-host   # pass the client's Host through
```

In the configuration file it is the `[proxy.reverse]` table (`upstream`, `rewrite_host`); more listeners can be added
while running through `POST /proxy/listeners` with a `reverse` field. The upstream is a scheme, host and optional
port only. A TLS client of a reverse listener is given a certificate for the name it asks for, signed by the Bosun
CA, and the listener's traffic to an `https` upstream is a separate TLS connection.

- **The scope gate applies.** The upstream must be in scope, like a Map Remote target; out-of-scope traffic and the
  global stop switch get a 403 and nothing is sent. Loopback and private upstreams need a scope rule that allows
  them (a literal IP rule, or `allow_private`).
- It is not a general proxy: `CONNECT` is refused and a client cannot steer a request to another host.
- It cannot be combined with `invisible` or `[proxy.auth]`. Outside loopback it needs `allow_clients`.
- Everything is recorded in History like any other traffic, with the client's original `Host` in the request.

## TLS key log (for Wireshark)

`bosun serve --tls-key-log keys.log` (or `tls_key_log_file` in the configuration file) writes the secrets of the TLS
connections the proxy handles to a file in the `SSLKEYLOGFILE` format. Point Wireshark at it (Preferences, Protocols,
TLS, "(Pre)-Master-Secret log filename") and a packet capture of those connections decrypts. Both legs are logged:
browser to Bosun, and Bosun to the target.

> **Warning.** The file lets anyone who has it and a capture read that traffic, passwords and tokens included. It is
> off by default, it is created readable by you only (on Unix), Bosun never reads it back or serves it, and it is not
> in project exports or backups. Keep it private and delete it when you are done. It cannot be turned on from the
> web UI or API, only by starting Bosun with the option. It covers the proxy's connections, not the Repeater,
> Intruder or scanner.

## The CA

To read HTTPS, Bosun makes a certificate for each site on the fly, signed by a certificate authority (CA) created
for your install. The CA is never shared between installs, and its key is encrypted at rest.

**Anyone who holds the CA key can impersonate any site to a browser that trusts the CA.** So:

- The easiest and safest way is **Open browser** in the top bar. The launched browser trusts the CA by pinning its
  public key and only for that profile. The CA is not installed anywhere.
  Chrome shows a bar there, "You are using an unsupported command-line flag: --ignore-certificate-errors-spki-list".
  That is expected: the flag is how it trusts only Bosun's CA. Use that profile for testing only.
- For your own browser, install the CA into a **separate profile only**, never into your everyday browser or the
  operating system's store.
- For a phone, a VM or anything else you must install a CA on, first replace the CA with one that is limited to the
  names you test.

### Getting the certificate

Either of these gives you the CA certificate (not the key):

- Browse to `http://bosun/` through the proxy and download it.
- `bosun ca export --out bosun-ca.pem` (add `--der` for a DER file). `bosun ca info` prints its fingerprints and
  expiry.

### Importing it

- **Firefox:** Settings, Privacy and Security, Certificates, View Certificates, Authorities, Import. Tick "Trust
  this CA to identify websites". Do this in a profile made for testing.
- **Chromium and Chrome:** Settings, Privacy and security, Security, Manage certificates (Authorities tab on
  Linux), Import. Use a dedicated profile or a separate `--user-data-dir`.
- **Operating-system stores** (Windows, macOS, the Linux trust store) affect every program. Avoid them on a machine
  you use for anything else.

### A CA for a device: limit it first

```sh
bosun ca rotate --permit-domain target.example --permit-domain other.example
```

The new CA is accepted only for those domains and never for IP addresses, so a leaked key cannot impersonate
anything else to that device. Restart Bosun, then export and install the new certificate.

### Expiry and rotation

The CA lasts three years. `bosun doctor` and the Settings page warn 30 days before it ends. To replace it, run
`bosun ca rotate`, restart Bosun and replace the installed copy. The old certificate stays in `ca/previous/` and its
key is deleted.

### Sites that pin certificates

Mobile apps and some sites refuse any CA you install. Those connections can be passed through without decryption
(the `tls_passthrough` list in the configuration file); they are not decrypted or recorded in detail.

For how the CA is protected and what it can reach, see the [threat model](../threat-model.md).
