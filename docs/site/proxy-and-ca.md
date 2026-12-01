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

## The CA

To read HTTPS, Bosun makes a certificate for each site on the fly, signed by a certificate authority (CA) created
for your install. The CA is never shared between installs, and its key is encrypted at rest.

**Anyone who holds the CA key can impersonate any site to a browser that trusts the CA.** So:

- The easiest and safest way is **Settings, Open browser**. The launched browser trusts the CA by pinning its
  public key and only for that profile. The CA is not installed anywhere.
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
