# Behind a reverse proxy

[HTTPS for the web UI](../ui-tls.md) recommends terminating TLS in a reverse proxy and shows the short version.
This page is the longer one: what Bosun checks on every request, what each setting does, configurations for Caddy
and nginx, and what the symptoms of each mistake look like.

## What goes through the proxy, and what does not

```
browser ──https──▶ reverse proxy ──http──▶ Bosun UI and API   (port 8090)

tested app / browser under test ──▶ Bosun intercepting proxy  (port 8080)   not through it
```

Only the **UI and API** (default `127.0.0.1:8090`) belong behind a reverse proxy. The **intercepting proxy**
(default `127.0.0.1:8080`) is a different service: clients point their HTTP proxy setting at it directly and it is
not a web site. Never publish it on the internet; if it must leave loopback, turn on `[proxy.auth]` first (see
[Containers](../containers.md)). The optional metrics listener (`metrics_listen`) has no authentication and stays on
a private network.

## What Bosun checks, and so what you must tell it

Bosun does not trust the network path in front of it. Four things matter when a proxy sits between the browser and
the UI.

1. **The `Host` header must be one Bosun serves.** A request for any other host name is answered `421 Misdirected
   Request` ("this server does not answer to that host name"). This is what stops a hostile page from reaching the
   API by re-pointing its own DNS name at your machine. Your public name goes in `api.hosts`, and the proxy must pass
   the original `Host` through (Caddy does by default; nginx needs `proxy_set_header Host $host`). A port in the
   header is ignored.
2. **The `Origin` header must be one Bosun serves.** Browsers send it on every write and on the WebSocket. Without
   configuration Bosun accepts only its own scheme, host names and **its own listening port**, which is never what
   the browser sees behind a proxy (`https://bosun.lab.example` is port 443, Bosun listens on 8090). Without
   `api.origins` every sign-in and every change fails with `403 cross-origin request refused`.
3. **Cookies must be `Secure`.** The session cookie is `HttpOnly` and `SameSite=Strict`. Bosun adds `Secure` when it
   serves TLS itself, when `api.secure_cookies = true`, or when a request from a trusted proxy says it was HTTPS.
   Set `secure_cookies = true` anyway, so a misrouted `http://` request never sets a cookie that travels in clear.
4. **The client address.** Sign-in rate limits and the audit log record the client's IP. Bosun believes
   `X-Forwarded-For` and `X-Forwarded-Proto` only from addresses in `api.trusted_proxies`; from anyone else they
   are ignored. It takes the right-most address in `X-Forwarded-For` that is not itself a trusted proxy, so what a
   client writes into the header does not choose its own address.

```toml
[api]
listen = "127.0.0.1:8090"                     # or "0.0.0.0:8090" inside a container, see below
hosts = ["bosun.lab.example"]                 # the Host the proxy forwards
origins = ["https://bosun.lab.example"]       # exactly what the browser sends as Origin: scheme, host, port if not default
secure_cookies = true
trusted_proxies = ["127.0.0.1/32"]            # the address the proxy connects from
```

`origins` is an exact match on scheme, host and port: for a proxy on a non-default port it is
`https://bosun.lab.example:8443`. A path prefix (serving the UI under `https://host/bosun/`) is **not** supported:
the UI and API use absolute paths, so give Bosun its own host name.

## Caddy

Caddy obtains a certificate for the name by itself, forwards `Host`, sets `X-Forwarded-For` and
`X-Forwarded-Proto`, and proxies WebSockets without extra settings.

```
bosun.lab.example {
    reverse_proxy 127.0.0.1:8090
}
```

Large project imports are limited by Bosun (70 MiB per request), not by Caddy, which has no default body limit.

## nginx

```
server {
    listen 443 ssl;
    server_name bosun.lab.example;
    ssl_certificate     /etc/ssl/bosun.crt;
    ssl_certificate_key /etc/ssl/bosun.key;

    # Project imports and large request bodies: Bosun accepts up to 70 MiB, nginx's default is 1 MiB.
    client_max_body_size 72m;

    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;

        # The live event stream is a WebSocket and is quiet when nothing is happening.
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1h;
    }
}
```

Use `$remote_addr`, not `$proxy_add_x_forwarded_for`: the proxy is the first hop that Bosun trusts, so it should
state who connected to it rather than pass on what the client claimed. `Connection "upgrade"` is sent on every
request here, which is fine for Bosun. If the idle connection is closed anyway, the UI reconnects by itself (with
growing waits up to about half a minute) and resumes from the last event it saw, so a short timeout shows up as
brief lags in live updates, not as lost data.

## Other proxies

Anything that does these things works the same way: terminate TLS; forward the original `Host`; set
`X-Forwarded-For` to the connecting client and `X-Forwarded-Proto` to `https`; upgrade WebSocket connections on
`/api/v1/events`; allow request bodies of at least 70 MiB on `/api/v1/` if you import projects; and do not cache
anything under `/api/`.

## In a container

Inside a container Bosun listens on `0.0.0.0:8090` (the image's `docker/bosun.toml` sets it), and the proxy reaches
it by service name on a private network. Put the settings above in your own `bosun.toml` and mount it over
`/etc/bosun/bosun.toml`, or change the copy you already mount. Then:

- **Do not publish 8090 to the host's public interface** if the proxy is the way in; publish it on `127.0.0.1` for
  local use at most.
- `trusted_proxies` must be the proxy container's address, or the network's subnet when the address is not fixed
  (for example `172.20.0.0/16`). Check what address Bosun actually sees: Docker's userland proxy and rootless
  Podman can make every client look like a private gateway address, and then `trusted_proxies` would trust all
  of it. Put the proxy and Bosun on a user-defined network and give `trusted_proxies` exactly that subnet.
- `hosts` is the public name, not the service name the proxy uses to connect. If the proxy forwards the service
  name as `Host`, set `proxy_set_header Host $host` (nginx) or leave Caddy's default.

See [Containers](../containers.md) for the Compose and Quadlet files.

## Single sign-on in front of Bosun

If a sign-in proxy (an `oauth2-proxy` and Caddy pair, for example) authenticates users before Bosun, Bosun can accept
its identity token instead of a password. That is a separate setting from this page's; see
[Login flows](../login-flows.md) for the supported setup, and note it needs its own `edge_trusted_proxies`.

## Symptoms

| What you see | Likely cause |
|---|---|
| `421 Misdirected Request`, "this server does not answer to that host name" | The name in the URL is not in `api.hosts`, or the proxy forwards a different `Host`. The server log has a warning with the name it saw. |
| Page loads but sign-in or any change fails with `403 cross-origin request refused` | `api.origins` is missing or does not match the browser's address exactly (scheme, host, port). |
| Page loads, sign-in works, then you are signed out at once | The browser dropped a `Secure` cookie because it reached the site over plain `http://`. Use the `https://` name only. |
| Everyone is rate-limited together, audit entries all show the proxy's address | `trusted_proxies` does not include the address the proxy connects from, so the forwarded headers are ignored. |
| The page works but live updates and the history do not refresh | The WebSocket at `/api/v1/events` is not upgraded: the proxy needs the `Upgrade` and `Connection` headers (nginx) or a version that proxies WebSockets. |
| A project import fails with `413` | The proxy's body limit is below the size of the file (nginx: `client_max_body_size`). |

`bosun doctor` warns when the UI is reachable from the network without TLS; it cannot see a proxy in front, so with
a proxy and `listen` on loopback that warning does not apply.
