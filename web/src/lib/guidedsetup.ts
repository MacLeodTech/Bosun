// The pure parts of guided phone and emulator setup (WP-78): which address a device should use and the steps for each
// platform. No network here; the page reads the proxy address and the flows and passes them in.

export type Platform = 'ios' | 'android' | 'android-emulator' | 'ios-simulator';

export const PLATFORMS: { id: Platform; label: string }[] = [
  { id: 'ios', label: 'iPhone or iPad' },
  { id: 'android', label: 'Android phone' },
  { id: 'android-emulator', label: 'Android emulator' },
  { id: 'ios-simulator', label: 'iOS Simulator' },
];

export interface Step {
  text: string;
  /** A command or value to copy, shown in a code block under the text. */
  code?: string;
}

export interface Facts {
  /** The address the device reaches Bosun at: a LAN IP or name, or 127.0.0.1 when a tunnel (adb reverse) is used. */
  host: string;
  port: number;
}

/** `127.0.0.1:8080` or `[::1]:8080` into its parts; null when it is not an address with a port. */
export function splitAddr(addr: string): { host: string; port: number } | null {
  const m = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})$/.exec(addr.trim());
  if (!m) return null;
  const port = Number(m[3]);
  if (port < 1 || port > 65535) return null;
  return { host: (m[1] ?? m[2]) as string, port };
}

/** A host name, IPv4 or IPv6 address and nothing else: the value is pasted into shell commands the owner copies. */
export const validHost = (h: string) =>
  /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(h) || /^[0-9A-Fa-f:]{2,39}$/.test(h);

export const isLoopback = (host: string) => host === 'localhost' || host === '::1' || /^127\./.test(host);

/** A host as it goes in a URL or a proxy field: IPv6 in brackets. */
export const hostText = (host: string) => (host.includes(':') && !host.startsWith('[') ? `[${host}]` : host);

/** What the device is told to use as the proxy: `host:port`. */
export const proxyText = (f: Facts) => `${hostText(f.host)}:${f.port}`;

/**
 * Where a device downloads the CA. `http://bosun/` is answered by the proxy itself, so it works only through the
 * proxy and needs no sign-in to the UI (the certificate is public).
 */
export const CA_PAGE = 'http://bosun/';
export const CA_DER = 'http://bosun/cert.der';

/** Does the proxy accept connections from a device on another machine, going by the address it listens on? */
export const reachableFromDevice = (listen: string) => {
  const a = splitAddr(listen);
  return !!a && !isLoopback(a.host);
};

export function steps(p: Platform, f: Facts): Step[] {
  switch (p) {
    case 'ios':
      return [
        { text: `Join the Wi-Fi network the computer is on. In Settings > Wi-Fi, tap the network's (i) button, then Configure Proxy > Manual. Server: ${f.host}, Port: ${f.port}. Save.` },
        { text: 'In Safari, open the CA page through the proxy and tap Allow when it asks to download a configuration profile.', code: CA_PAGE },
        { text: 'Settings > General > VPN & Device Management > the Bosun profile > Install.' },
        { text: 'Then trust it: Settings > General > About > Certificate Trust Settings, switch the Bosun CA on. Without this step apps and Safari still refuse the certificate.' },
        { text: 'Some apps pin their certificate and will fail even now; that is the app, not the setup.' },
      ];
    case 'android':
      return [
        { text: `On the same Wi-Fi network: Settings > Wi-Fi > the network > Advanced > Proxy > Manual. Host name: ${f.host}, Port: ${f.port}.` },
        { text: 'In Chrome, download the certificate through the proxy.', code: CA_DER },
        { text: 'Settings > Security (or Security & privacy > More security settings) > Encryption & credentials > Install a certificate > CA certificate, and pick the downloaded file. Android warns that the network may be monitored; that is expected.' },
        { text: 'Android 7 and later: apps trust only the system store unless they opt in to user certificates, so most apps will not accept this CA. Browsers do. For an app you build, add a network security config that trusts user certificates in debug builds.' },
      ];
    case 'android-emulator':
      return [
        { text: "With adb on your PATH and the emulator running, make the proxy reachable at the emulator's own loopback. This works even when Bosun listens only on 127.0.0.1.", code: `adb reverse tcp:${f.port} tcp:${f.port}` },
        { text: 'Point the emulator at it.', code: `adb shell settings put global http_proxy 127.0.0.1:${f.port}` },
        { text: "In the emulator's browser, download the CA from the proxy, then install it under Settings > Security > Encryption & credentials > Install a certificate > CA certificate.", code: CA_DER },
        { text: 'Without adb reverse: the host is 10.0.2.2 inside the emulator, so use that with the port. Bosun must then listen on a non-loopback address with proxy login on.', code: `10.0.2.2:${f.port}` },
        { text: 'When you are done, remove the setting.', code: 'adb shell settings put global http_proxy :0' },
      ];
    case 'ios-simulator':
      return [
        { text: 'The simulator uses the Mac\'s system proxy, so on the Mac that runs Bosun set the web proxy for the active network service (list them with `networksetup -listallnetworkservices` if "Wi-Fi" is not yours).', code: `networksetup -setwebproxy "Wi-Fi" ${hostText(f.host)} ${f.port}\nnetworksetup -setsecurewebproxy "Wi-Fi" ${hostText(f.host)} ${f.port}` },
        { text: "Put the CA in the simulator's trust store: export it, then add it to the booted simulator. (CA page for reference: http://bosun/ through the proxy.)", code: 'bosun ca export --out bosun-ca.pem\nxcrun simctl keychain booted add-root-cert bosun-ca.pem' },
        { text: 'Turn the system proxy off when you are done.', code: 'networksetup -setwebproxystate "Wi-Fi" off\nnetworksetup -setsecurewebproxystate "Wi-Fi" off' },
      ];
  }
}

/** The oldest flow recorded after `baseline` that came in through the proxy. */
export function newerProxyFlow<T extends { id: number; source: string }>(flows: T[], baseline: number): T | null {
  const hits = flows.filter((f) => f.id > baseline && f.source === 'proxy');
  return hits.length ? hits.reduce((a, b) => (a.id < b.id ? a : b)) : null;
}
