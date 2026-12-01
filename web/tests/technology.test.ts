// The Technology panel's grouping: fingerprints with their known-vulnerable advisories, read back from the issues.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseFingerprint, parseVulnerable, technologies, type IssueLike } from '../src/lib/technology.ts';

let n = 0;
const issue = (rule: string, title: string, severity: IssueLike['severity'], detail = '', host = 'shop.test'): IssueLike => ({
  id: ++n, rule, title, detail, severity, scheme: 'https', host, port: 443, count: 1, status: 'new',
});

test('titles are read back into product, version and advisory', () => {
  assert.deepEqual(parseFingerprint('Software version disclosed: apache 2.4.49'), { product: 'apache', version: '2.4.49' });
  assert.deepEqual(parseFingerprint('Technology detected: nginx'), { product: 'nginx', version: null });
  assert.deepEqual(parseFingerprint('Technology detected: apache httpd'), { product: 'apache httpd', version: null });
  assert.equal(parseFingerprint('Something else: x'), null);
  assert.deepEqual(parseVulnerable('Known vulnerable component: apache 2.4.49 (CVE-2021-41773)'), { product: 'apache', version: '2.4.49', advisory: 'CVE-2021-41773' });
  assert.equal(parseVulnerable('Known vulnerable component: apache (CVE-1)'), null);
});

test('advisories attach to their technology on the same site, worst first, and vulnerable sites sort first', () => {
  const list = [
    issue('technology-fingerprint', 'Technology detected: express', 'info'),
    issue('technology-fingerprint', 'Software version disclosed: apache 2.4.49', 'info'),
    issue('technology-fingerprint', 'Software version disclosed: php 7.4.3', 'info', 'Read from the response header: php 7.4.3 (a ubuntu package).'),
    issue('vulnerable-component', 'Known vulnerable component: apache 2.4.49 (CVE-2021-42013)', 'high'),
    issue('vulnerable-component', 'Known vulnerable component: apache 2.4.49 (CVE-2021-41773)', 'high'),
    issue('vulnerable-component', 'Known vulnerable component: php 7.4.3 (TEST-1)', 'medium', 'The banner shows a ubuntu package. ubuntu usually back-ports security fixes without changing the upstream version.'),
    // The same product and version on another site is not this one's advisory.
    issue('vulnerable-component', 'Known vulnerable component: apache 2.4.49 (CVE-X)', 'high', '', 'other.test'),
    issue('xss', 'Reflected XSS', 'high'),
  ];
  const t = technologies(list);
  assert.deepEqual(t.map((x) => x.product), ['apache', 'php', 'express']);
  assert.deepEqual(t[0].vulns.map((v) => v.advisory), ['CVE-2021-41773', 'CVE-2021-42013']);
  assert.equal(t[1].distro, 'ubuntu');
  assert.equal(t[1].vulns[0].backportLikely, true);
  assert.equal(t[0].vulns[0].backportLikely, false);
  assert.equal(t[2].vulns.length, 0);
});
