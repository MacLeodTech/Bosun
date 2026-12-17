# Configuring the proxy and installing the CA

## Ways in, from the least to the most invasive

Pick the first one that works for what you are testing. Each says what it changes on the machine.

| Way in | What it changes | Use it for |
| --- | --- | --- |
| **The bare binary** (`bosun --portable serve`, see [portable mode](desktop-and-cli.md)) | Nothing but a `bosun-data` folder beside the program | Running Bosun at all, with no install and no administrator rights |
| **A phone or emulator** (see [Phones and emulators](phones-and-emulators.md)) | That device's proxy setting, and its trust store | Mobile apps and mobile browsers |
| **Open browser** (header) | One browser profile, inside Bosun's data folder | Web apps and sites, in a browser |
| **`bosun run -- <command>`** | One process, for as long as it runs | Command-line tools, scripts, language runtimes, API clients, anything that reads proxy variables |
| **A reverse listener** (`serve --reverse-upstream`) | Nothing: you point the client at Bosun | Apps that ignore proxy settings but let you change the server address |
| **Your own browser's proxy settings** | That browser profile | A browser you already set up |
| **Local capture** (`bosun capture print`) | The system: a firewall rule or the system proxy | Last resort, for apps that ignore proxy variables and flags |

Trusting the Bosun CA for the whole system is a separate, opt-in step with its own risk: see [The CA](#the-ca).

## Run one command through Bosun

```sh
bosun run -- curl https://example.com
bosun run -- python3 client.py
bosun run --no-proxy internal.example -- npm test
```

`bosun run` starts the command with the proxy and the CA made visible to that process and nothing else. It sets
`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (and the lower-case forms), `NO_PROXY`, and the CA bundle variables the
common runtimes read (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
`GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `PIP_CERT`, `npm_config_cafile`, `DENO_CERT`) pointing at
Bosun's CA. It prints what it set, and exits with the command's own exit code (128 plus the signal number when a
signal ended it). Ctrl-C goes to the command.

- **Which proxy.** `--proxy ADDR` if given; else the proxy already listening at the configured address (a running
  `bosun serve`, so you watch the traffic in the UI as it happens); else Bosun starts a record-only engine for the
  length of the run and stops it afterwards. Its traffic is recorded in the project, to look at later with
  `bosun serve`.
- **Localhost is proxied too.** `NO_PROXY` is empty unless you pass `--no-proxy`, and one inherited from your shell is
  replaced, so the app under test on `localhost` is captured. (Go and the JVM skip the proxy for localhost on their
  own; the JVM's default is cleared here, Go's cannot be.)
- **The CA is trusted only by that process.** Most of these variables replace the program's built-in list of
  authorities with Bosun's CA alone, which is fine because every certificate it sees comes from the proxy. Nothing is
  put in the system trust store and no system proxy changes.
- **The rules still apply.** The command's requests are made through the proxy, so scope, the stop switch and the
  rest apply to them as to any other client.

What it cannot do:

- **Programs that ignore these variables** (some native apps, programs with their own proxy setting) are not
  captured. Try their own proxy setting, a [reverse listener](#reverse-proxy-mode), or, last, local capture.
- **Programs that use the Windows certificate store** ignore the bundle variables. This includes the `curl.exe` that
  ships with Windows (it uses schannel) and many .NET and native apps. They fail with an untrusted-root error. For
  curl, pass the CA file path that `bosun run` prints on its "trust only the Bosun CA" line, and turn off schannel's
  revocation check (the CA has no revocation endpoint):
  `bosun run -- curl --ssl-no-revoke --cacert <that path> https://example.com`. A curl built with OpenSSL reads the
  variables as normal.
- **Pinned certificates** fail, as with any interception.
- **Java** is given the proxy properties through `JAVA_TOOL_OPTIONS` but not a trust store, because that has to be a
  Java key store. Import the CA into a copy: `keytool -importcert -alias bosun -file "<data>/run/bosun-ca.pem"
  -keystore bosun.jks -storepass changeit -noprompt`, then add `-Djavax.net.ssl.trustStore=bosun.jks
  -Djavax.net.ssl.trustStorePassword=changeit` to `JAVA_TOOL_OPTIONS`.
- **A program that starts others** passes the variables on to them, which is usually what you want.

## Pointing a browser at the proxy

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

## Local capture: the last resort

For an app that ignores proxy variables and flags and cannot be pointed at a reverse listener, `bosun capture print
--os linux|macos|windows` prints (and runs nothing) the firewall rules or the system proxy settings that send this
machine's traffic to the proxy, with the commands that undo them. It changes the system and needs administrator
rights, so read the plan before you run it and run the teardown when you are done.


## TLS key log (for Wireshark)

`bosun serve --tls-key-log keys.log` (or `tls_key_log_file` in the configuration file) writes the secrets of the TLS
connections the proxy handles to a file in the `SSLKEYLOGFILE` format. Point Wireshark at it (Preferences, Protocols,
TLS, "(Pre)-Master-Secret log filename") and a packet capture of those connections decrypts. Both legs are logged:
browser to Bosun, and Bosun to the target.

> **Warning.** The file lets anyone who has it and a capture read that traffic, passwords and tokens included. It is
> off by default, it is created readable by you only (on Unix), Bosun never reads it back or serves it, and it is not
> in project exports or backups. Keep it private and delete it when you are done. It cannot be turned on from the
> web UI or API, only by starting Bosun with the option. By default it covers
> the proxy's connections only.

To decrypt the requests Bosun's own tools send (Repeater, Intruder, the scanners, the crawler and the sequencer) as well,
add `--tls-key-log-tools` (or `tls_key_log_tools = true` next to `tls_key_log_file`). The tools write to the same file,
so one Wireshark setting covers everything; the option needs the file and prints a second warning at start-up. Connections
made through the legacy OpenSSL path (`legacy_tls_hosts`) are not logged.

## HTTP/3 (QUIC)

Browsers going through the proxy's main listener stay on HTTP/2: `CONNECT` carries TCP only. Two settings (in the
configuration file's `proxy` section, both need a restart) deal with HTTP/3:

- `strip_alt_svc` (on by default) removes the `Alt-Svc` header from responses before the browser sees them. Without
  that, a browser that learns a site speaks HTTP/3 could switch to QUIC around the proxy, and Bosun would no longer see
  its traffic. History still shows the header the site sent. Turn it off only if you want clients to try QUIC themselves.
- `http3_hosts` (empty by default) lists hosts the proxy reaches over HTTP/3 instead of TCP, for `https` targets, for
  example `http3_hosts = ["quic.example"]`. If the QUIC handshake fails (UDP blocked, no HTTP/3 on that port) the request
  goes over TCP as usual and HTTP/3 is not tried again for that host for a minute. The history shows `HTTP/3` in the
  response's first line when QUIC was used. It cannot be combined with an upstream HTTP or SOCKS5 proxy, which do not
  carry UDP. Requests to those hosts are read whole before they are sent, so very large uploads count against
  `max_request_body` and the memory budget.

### HTTP/3 clients

A reverse or transparent (invisible) listener can also take HTTP/3 from clients: tick "HTTP/3 (UDP)" when adding it in
Settings → Listeners, or use the button on its row, or set `http3 = true` in the `proxy` section for the configured
listener (restart needed). Bosun then listens on UDP at the same address and port. Clients must trust the Bosun CA, just
as for HTTPS; the certificate is made for the name the client asked for (a reverse listener uses its upstream's name if
the client sent none). Requests are recorded, held in the intercept queue and edited like any other, and History shows
`HTTP/3` as their version. A transparent listener has no way to learn the original UDP destination, so the target is the
name in the handshake on port 443. A browser behind an explicit proxy never sends QUIC to it; to try this with Chrome,
start it with `--enable-quic --origin-to-force-quic-on=host:port` and trust the CA (for example with
`--ignore-certificate-errors-spki-list`, as Bosun's own browser does).

## The CA

To read HTTPS, Bosun makes a certificate for each site on the fly, signed by a certificate authority (CA) created
for your install. The CA is never shared between installs, and its key is encrypted at rest.

**Anyone who holds the CA key can impersonate any site to a browser that trusts the CA.** So:

- The easiest and safest way is **Open browser** in the header. The launched browser trusts the CA by pinning its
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
