# Phones and emulators

Open **Phone & emulator setup** in the rail (or the command palette). It shows the proxy address, the steps for the
device you pick, the CA address and a check that a request from the device reached Bosun. It changes nothing: the
commands are for you to copy and run. The same steps are here for reference.

Before you start, a phone must be able to reach the proxy. `bosun serve` listens on `127.0.0.1:8080`, which only this
computer can reach. For a phone, set `proxy.listen` to an address on your network, widen `proxy.allow_clients` to the
phone's network and turn on `[proxy.auth]` when others share the network (see
[Configuring the proxy](proxy-and-ca.md#pointing-a-browser-at-the-proxy)). Emulators and simulators on the same
machine do not need this.

## The CA

With the proxy set on the device, open `http://bosun/` in its browser. The proxy answers that address itself, so no
sign-in is needed and it works only through the proxy. Compare the fingerprint on that page with the one in the
wizard. `http://bosun/cert.der` and `http://bosun/cert.pem` give the file directly. The wizard also draws a QR code of
`http://bosun/`: scan it once the proxy is set, or type the address. For a device you carry around, limit the CA first (see
[The CA](proxy-and-ca.md#a-ca-for-a-device-limit-it-first)).

## iPhone and iPad

1. Settings > Wi-Fi > the network's (i) > Configure Proxy > Manual: the computer's address and the proxy port.
2. In Safari open `http://bosun/` and allow the profile download.
3. Settings > General > VPN & Device Management > the profile > Install.
4. Settings > General > About > Certificate Trust Settings: switch the Bosun CA on. Without this, it is not trusted.

## Android phone

1. Settings > Wi-Fi > the network > Advanced > Proxy > Manual: the computer's address and the proxy port.
2. Download `http://bosun/cert.der` in Chrome.
3. Settings > Security > Encryption & credentials > Install a certificate > CA certificate.

Android 7 and later: apps trust only the system store unless they opt in to user certificates. Browsers accept the CA;
most apps do not. For an app you build, add a network security config that trusts user certificates in debug builds.

## Android emulator

```sh
adb reverse tcp:8080 tcp:8080
adb shell settings put global http_proxy 127.0.0.1:8080
```

`adb reverse` makes the proxy reachable at the emulator's own loopback, so Bosun can stay on `127.0.0.1`. Install the
CA as for a phone. Without `adb reverse`, the host is `10.0.2.2` inside the emulator, but then Bosun must listen on
a non-loopback address. Undo with `adb shell settings put global http_proxy :0`.

## iOS Simulator

The simulator uses the Mac's system proxy:

```sh
networksetup -setwebproxy "Wi-Fi" 127.0.0.1 8080
networksetup -setsecurewebproxy "Wi-Fi" 127.0.0.1 8080
bosun ca export --out bosun-ca.pem
xcrun simctl keychain booted add-root-cert bosun-ca.pem
```

Turn the proxy off afterwards with `networksetup -setwebproxystate "Wi-Fi" off` and
`networksetup -setsecurewebproxystate "Wi-Fi" off`. Every app on the Mac then goes through Bosun while it is on.

## The check

Press **Start check**, then open any web page on the device. The wizard remembers the newest recorded request, waits
for a newer one that came in through the proxy and shows its method, host and path. A request outside the scope is
recorded only when "record out-of-scope traffic" is on. If nothing arrives, check the address and port, that both
are on the same network, and any firewall on the computer. Fetching `http://bosun/` itself is not recorded.

Apps that pin their certificate fail whatever you do; that is the app.
