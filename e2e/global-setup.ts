import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';
import { chromium } from '@playwright/test';
import { binary, startEngine, startHelper } from './engine';
import { LOOKOUT_API_PORT, LOOKOUT_DNS_PORT, LOOKOUT_HTTP_PORT, LOOKOUT_SMTP_PORT, PROXY_PORT, TARGET_PORT, TESTBED_PORT, UI_PORT } from './ports';
import { startTarget } from './target';

/**
 * Starts the target, Lookout (the out-of-band server), the planted-vulnerability testbed (its blind SSRF calls
 * Lookout) and `bosun serve`, and returns the function that stops them.
 */
export default async function globalSetup() {
  binary('bosun', 'BOSUN_BIN'); // fail early with a clear message
  const lookoutBin = binary('bosun-lookout', 'BOSUN_LOOKOUT_BIN');
  const testbedBin = binary('bosun-testbed', 'BOSUN_TESTBED_BIN');

  const target: http.Server = await startTarget(TARGET_PORT);
  const stoppers: (() => void)[] = [];

  // Lookout: a client key, a config naming only its hash, and loopback listeners on fixed ports.
  const keygen = execFileSync(lookoutBin, ['keygen', 'e2e'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const key = /^key: (\S+)/m.exec(keygen)?.[1];
  const hash = /^key_sha256 = "(\S+)"/m.exec(keygen)?.[1];
  if (!key || !hash) throw new Error(`unexpected \`bosun-lookout keygen\` output:\n${keygen}`);
  const lookoutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bosun-e2e-lookout-'));
  const config = path.join(lookoutDir, 'lookout.toml');
  fs.writeFileSync(
    config,
    [
      'domain = "oast.test"',
      'public_ipv4 = "192.0.2.7"',
      `dns_listen = "127.0.0.1:${LOOKOUT_DNS_PORT}"`,
      `http_listen = "127.0.0.1:${LOOKOUT_HTTP_PORT}"`,
      `smtp_listen = "127.0.0.1:${LOOKOUT_SMTP_PORT}"`,
      `api_listen = "127.0.0.1:${LOOKOUT_API_PORT}"`,
      '[[client]]',
      'name = "e2e"',
      `key_sha256 = "${hash}"`,
      '',
    ].join('\n'),
  );
  stoppers.push(await startHelper('lookout', lookoutBin, ['serve', '--config', config], /Lookout is listening/));
  process.env.BOSUN_E2E_OAST_KEY = key;

  // The testbed's `/fetch` connects to Lookout's HTTP listener for any http:// URL it is given.
  stoppers.push(
    await startHelper('testbed', testbedBin, [`127.0.0.1:${TESTBED_PORT}`, `127.0.0.1:${LOOKOUT_HTTP_PORT}`], /testbed on /),
  );

  // The engine finds a browser for the Spider's "Use a real browser" the way a user's machine would; here the one
  // Playwright installed is the fallback (BOSUN_BROWSER wins when set).
  const playwrightChromium = chromium.executablePath();
  const browser = process.env.BOSUN_BROWSER ?? (fs.existsSync(playwrightChromium) ? playwrightChromium : undefined);
  process.env.BOSUN_E2E_BROWSER = browser ?? '';
  // The browser's own sandbox needs user namespaces, which CI containers and some hosts refuse (the crawl then
  // reports "the browser exited at start up"). The only pages it loads here are the suite's own, so it is off.
  const engineConfig = path.join(lookoutDir, 'bosun.toml');
  fs.writeFileSync(engineConfig, '[browser]\nno_sandbox = true\n');
  const engine = await startEngine({
    proxyPort: PROXY_PORT,
    uiPort: UI_PORT,
    logName: 'bosun-server.log',
    env: { BOSUN_CONFIG: engineConfig, ...(browser ? { BOSUN_BROWSER: browser } : {}) },
  });
  process.env.BOSUN_E2E_SETUP_CODE = engine.setupCode;

  return async () => {
    await engine.stop();
    for (const s of stoppers) s();
    await new Promise((r) => target.close(r));
    fs.rmSync(lookoutDir, { recursive: true, force: true });
  };
}
