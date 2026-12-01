import { type ChildProcess, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const root = path.resolve(import.meta.dirname, '..');

/** A binary built by cargo (`target/debug/<name>`); `envVar` overrides the path. */
export function binary(name: string, envVar?: string): string {
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  const bin = (envVar && process.env[envVar]) || path.join(root, 'target', 'debug', exe);
  if (!fs.existsSync(bin)) {
    throw new Error(`no ${name} binary at ${bin}: run \`cargo build -p bosun -p bosun-lookout -p bosun-testbed\`${envVar ? ` or set ${envVar}` : ''}`);
  }
  return bin;
}

export type Engine = { setupCode: string; dataDir: string; stop: () => Promise<void> };

/**
 * Start `bosun serve` with a throw-away data directory and wait for its first-run setup code. `env` is the whole
 * environment of the engine (apart from PATH). What it prints is kept in `test-results/<logName>`: a failed CI run
 * uploads it next to the traces.
 */
export async function startEngine(opts: { proxyPort: number; uiPort: number; env?: Record<string, string>; logName: string }): Promise<Engine> {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bosun-e2e-'));
  const child: ChildProcess = spawn(
    binary('bosun', 'BOSUN_BIN'),
    ['serve', '--data-dir', dataDir, '--proxy', `127.0.0.1:${opts.proxyPort}`, '--listen', `127.0.0.1:${opts.uiPort}`],
    { stdio: ['ignore', 'ignore', 'pipe'], env: { PATH: process.env.PATH ?? '', BOSUN_LOG: 'warn', ...opts.env } },
  );
  const logDir = path.join(root, 'e2e', 'test-results');
  fs.mkdirSync(logDir, { recursive: true });
  const logFile = fs.createWriteStream(path.join(logDir, opts.logName));
  let log = '';
  const setupCode = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`bosun did not print a setup code in 30 s:\n${log}`)), 30_000);
    child.once('exit', (c) => reject(new Error(`bosun exited early (${c}):\n${log}`)));
    child.stderr!.on('data', (d: Buffer) => {
      log += d.toString();
      logFile.write(d);
      const m = /setup code: (\S+)/.exec(log);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]!);
      }
    });
  });
  return {
    setupCode,
    dataDir,
    stop: async () => {
      child.removeAllListeners('exit');
      child.kill('SIGTERM');
      logFile.end();
      await new Promise((r) => setTimeout(r, 300));
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

/** Start a helper process (Lookout, the testbed) and wait until a line of its output matches `ready`. */
export async function startHelper(name: string, bin: string, args: string[], ready: RegExp, env: Record<string, string> = {}) {
  const child = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH ?? '', ...env } });
  const logDir = path.join(root, 'e2e', 'test-results');
  fs.mkdirSync(logDir, { recursive: true });
  const logFile = fs.createWriteStream(path.join(logDir, `${name}.log`));
  let log = '';
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${name} was not ready in 30 s:\n${log}`)), 30_000);
    child.once('exit', (c) => reject(new Error(`${name} exited early (${c}):\n${log}`)));
    const on = (d: Buffer) => {
      log += d.toString();
      logFile.write(d);
      if (ready.test(log)) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stderr!.on('data', on);
    child.stdout!.on('data', on);
  });
  child.stderr!.resume();
  child.stdout!.resume();
  return () => {
    child.removeAllListeners('exit');
    child.kill('SIGTERM');
    logFile.end();
  };
}
