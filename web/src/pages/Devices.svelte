<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { FlowSummary } from '../lib/types';
  import { CA_PAGE, PLATFORMS, newerProxyFlow, proxyText, reachableFromDevice, splitAddr, steps, validHost, type Platform } from '../lib/guidedsetup';

  interface ProxyInfo { listen: string; auth_required: boolean }
  interface CaInfo { fingerprint_sha256: string }
  interface CaQr { text: string; size: number; path: string }

  let info = $state<ProxyInfo | null>(null);
  let ca = $state<CaInfo | null>(null);
  let qr = $state<CaQr | null>(null);
  let error = $state('');
  let platform = $state<Platform>('ios');
  // The name or address the device uses to reach this computer. The browser cannot know a LAN address, so it is typed;
  // it starts as the address this page was opened at when that is not loopback.
  let host = $state(['localhost', '127.0.0.1', '[::1]', ''].includes(location.hostname) ? '' : location.hostname);
  let copied = $state('');

  const addr = $derived(info ? splitAddr(info.listen) : null);
  // The Android emulator reaches the proxy through `adb reverse` at the emulator's own 127.0.0.1.
  const viaTunnel = $derived(platform === 'android-emulator');
  const deviceHost = $derived(viaTunnel || platform === 'ios-simulator' ? '127.0.0.1' : validHost(host.trim()) ? host.trim() : '');
  const facts = $derived(addr ? { host: deviceHost || '<this computer\'s address>', port: addr.port } : null);
  const plan = $derived(facts ? steps(platform, facts) : []);
  const needsLan = $derived(platform === 'ios' || platform === 'android');

  // The connectivity check: remember the newest flow, then wait for a proxy flow after it.
  type Check = { state: 'idle' } | { state: 'waiting'; baseline: number } | { state: 'ok'; flow: FlowSummary } | { state: 'fail'; why: string };
  let check = $state<Check>({ state: 'idle' });
  let timer: ReturnType<typeof setInterval> | undefined;
  const stop = () => { if (timer) clearInterval(timer); timer = undefined; };

  async function start() {
    stop();
    try {
      const newest = await api.get<FlowSummary[]>('/flows?limit=1');
      check = { state: 'waiting', baseline: newest[0]?.id ?? 0 };
      timer = setInterval(poll, 1500);
    } catch (e) {
      check = { state: 'fail', why: e instanceof Error ? e.message : String(e) };
    }
  }
  async function poll() {
    if (check.state !== 'waiting') return stop();
    try {
      const hit = newerProxyFlow(await api.get<FlowSummary[]>('/flows?limit=30&source=proxy'), check.baseline);
      if (hit) { check = { state: 'ok', flow: hit }; stop(); }
    } catch (e) {
      check = { state: 'fail', why: e instanceof Error ? e.message : String(e) };
      stop();
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = text;
    } catch {
      copied = '';
    }
  }

  onMount(async () => {
    try {
      [info, ca, qr] = await Promise.all([api.get<ProxyInfo>('/proxy'), api.get<CaInfo>('/ca'), api.get<CaQr>('/ca/qr')]);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
  });
  onDestroy(stop);
</script>

<div class="devices" data-testid="devices">
  <h2>Phone and emulator setup</h2>
  <p class="small muted">Point a phone or an emulator at Bosun in three steps: set its proxy, install the Bosun CA, and check that a request arrives. Nothing here changes the device or this computer; the commands are for you to run.</p>
  {#if error}<p class="error" role="alert">{error}</p>{/if}

  {#if info && addr && facts}
    <section aria-label="Proxy address">
      <h3>1. The proxy</h3>
      <p>Bosun's proxy listens on <code data-testid="listen">{info.listen}</code>.</p>
      <div role="radiogroup" aria-label="Device" class="row">
        {#each PLATFORMS as p (p.id)}
          <label><input type="radio" name="platform" value={p.id} bind:group={platform} /> {p.label}</label>
        {/each}
      </div>
      {#if needsLan}
        <label class="row">This computer's address as the device sees it
          <input class="mono" aria-label="Address of this computer" placeholder="192.168.1.20" bind:value={host} />
        </label>
        {#if host.trim() && !validHost(host.trim())}<p class="error" role="alert">That is not a host name or IP address.</p>{/if}
        {#if !reachableFromDevice(info.listen)}
          <p class="warn" role="note" data-testid="loopback-note">The proxy listens only on {addr.host}, which a phone cannot reach. Set <code>proxy.listen</code> to an address on your network and widen <code>proxy.allow_clients</code> to the phone's network (see the configuration file), and turn on proxy login (<code>[proxy.auth]</code>) when anyone else shares that network.{info.auth_required ? '' : ' Proxy login is off right now.'}</p>
        {/if}
      {/if}
      <p>Proxy for the device: <code data-testid="device-proxy">{proxyText(facts)}</code>
        <button onclick={() => copy(proxyText(facts))}>Copy</button></p>
    </section>

    <section aria-label="Certificate">
      <h3>2. The CA</h3>
      <p>With the proxy set, open <code data-testid="ca-url">{CA_PAGE}</code> in the device's browser. The proxy answers that address itself, so it needs no sign-in and works only through the proxy. Check the fingerprint on that page against this one:</p>
      {#if ca}<p><code class="wrap" data-testid="ca-fingerprint">{ca.fingerprint_sha256}</code></p>{/if}
      {#if qr}
        <svg class="qr" data-testid="ca-qr" viewBox="0 0 {qr.size} {qr.size}" role="img" aria-label="QR code of {qr.text}" shape-rendering="crispEdges">
          <rect width={qr.size} height={qr.size} class="qr-bg" />
          <path d={qr.path} class="qr-fg" />
        </svg>
      {/if}
      <p class="small muted">Scan the code on the device once the proxy is set, or type the address. The certificate limits which names it can sign for if you set <code>permitted_domains</code>; do that for a device you will carry around (see the CA section of the proxy page in the docs).</p>
    </section>

    <section aria-label="Steps">
      <h3>3. Steps for {PLATFORMS.find((p) => p.id === platform)?.label}</h3>
      <ol data-testid="steps">
        {#each plan as s, i (i)}
          <li>{s.text}
            {#if s.code}<pre class="code">{s.code}</pre><button onclick={() => copy(s.code ?? '')}>{copied === s.code ? 'Copied' : 'Copy'}</button>{/if}
          </li>
        {/each}
      </ol>
    </section>

    <section aria-label="Connectivity check">
      <h3>4. Check</h3>
      <p>Press the button, then open any <code>http://</code> or <code>https://</code> page on the device. This page waits for the request to be recorded. A request outside the scope is recorded only when "record out-of-scope traffic" is on.</p>
      <button class="primary" onclick={start} disabled={check.state === 'waiting'}>{check.state === 'waiting' ? 'Waiting for a request...' : 'Start check'}</button>
      <div role="status" data-testid="check-result">
        {#if check.state === 'ok'}
          <p class="ok">Received: {check.flow.method} {check.flow.scheme}://{check.flow.host}{check.flow.path} (flow {check.flow.id}). The device is connected{check.flow.scheme === 'https' && check.flow.status ? ' and the CA is trusted' : ''}.</p>
        {:else if check.state === 'waiting'}
          <p class="muted">Nothing yet. If nothing arrives: is the proxy address right, are both on the same network, is a firewall in the way?</p>
        {:else if check.state === 'fail'}
          <p class="error" role="alert">{check.why}</p>
        {/if}
      </div>
    </section>
  {:else if !error}
    <p class="muted">Loading...</p>
  {/if}
</div>

<style>
  .qr { width: 11rem; height: 11rem; display: block; margin: 0.5rem 0; }
  .qr-bg { fill: #fff; }
  .qr-fg { fill: #000; }
  .devices { overflow: auto; padding: 1rem 1.5rem; flex: 1; max-width: 60rem; }
  h2 { font-size: 1.05rem; color: var(--accent); margin: 0 0 .5rem; }
  h3 { font-size: .95rem; margin: 1.2rem 0 .4rem; }
  .row { display: flex; gap: .75rem; align-items: center; margin: .5rem 0; flex-wrap: wrap; }
  .code { background: var(--bg-2, rgba(127, 127, 127, .12)); padding: .4rem .6rem; overflow-x: auto; margin: .3rem 0; user-select: all; }
  .wrap { word-break: break-all; }
  li { margin-bottom: .6rem; }
</style>
