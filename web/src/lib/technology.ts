// Technology fingerprints and known-vulnerable components (WP-82): the pure part of the Technology panel.
// The server raises these as issues of two rules; this reads their titles and details back into rows. Everything is
// the scanner's own wording or the target's text, and is only ever shown as text.

export const RULE_TECH = 'technology-fingerprint';
export const RULE_VULN = 'vulnerable-component';

export interface IssueLike {
  id: number;
  rule: string;
  title: string;
  detail: string;
  severity: 'high' | 'medium' | 'low' | 'info';
  scheme: string;
  host: string;
  port: number;
  count: number;
  status: string;
}

export interface Tech {
  /** `https://host:port`. */
  site: string;
  product: string;
  version: string | null;
  /** The distribution that packaged it, when the banner says so. */
  distro: string | null;
  issue: IssueLike;
  /** The advisories that cover this product and version. */
  vulns: Vuln[];
}

export interface Vuln {
  advisory: string;
  /** A distribution package of unknown patch level: a lead to check, not a conclusion. */
  backportLikely: boolean;
  issue: IssueLike;
}

const site = (i: IssueLike) => `${i.scheme}://${i.host}:${i.port}`;

/** `Software version disclosed: apache 2.4.49` and `Technology detected: nginx`. */
export function parseFingerprint(title: string): { product: string; version: string | null } | null {
  const m = /^(?:Software version disclosed|Technology detected): (.+?)(?: (\d\S*))?$/.exec(title);
  return m ? { product: m[1]!, version: m[2] ?? null } : null;
}

/** `Known vulnerable component: apache 2.4.49 (CVE-2021-41773)`. */
export function parseVulnerable(title: string): { product: string; version: string; advisory: string } | null {
  const m = /^Known vulnerable component: (.+?) (\d\S*) \((.{1,64})\)$/.exec(title);
  return m ? { product: m[1]!, version: m[2]!, advisory: m[3]! } : null;
}

const DISTRO = /\(a ([a-z]+) package\)/;
const BACKPORT_LEAD = /usually back-ports security fixes/;

const RANK = { high: 3, medium: 2, low: 1, info: 0 } as const;

/** Group the issues of the two rules by site, with each technology's advisories under it. */
export function technologies(issues: IssueLike[]): Tech[] {
  const out: Tech[] = [];
  const by = new Map<string, Tech>();
  for (const i of issues) {
    if (i.rule !== RULE_TECH) continue;
    const p = parseFingerprint(i.title);
    if (!p) continue;
    const t: Tech = { site: site(i), ...p, distro: DISTRO.exec(i.detail)?.[1] ?? null, issue: i, vulns: [] };
    by.set(`${t.site}|${p.product}|${p.version ?? ''}`, t);
    out.push(t);
  }
  for (const i of issues) {
    if (i.rule !== RULE_VULN) continue;
    const p = parseVulnerable(i.title);
    if (!p) continue;
    by.get(`${site(i)}|${p.product}|${p.version}`)?.vulns.push({ advisory: p.advisory, backportLikely: BACKPORT_LEAD.test(i.detail), issue: i });
  }
  for (const t of out) t.vulns.sort((a, b) => RANK[b.issue.severity] - RANK[a.issue.severity] || a.advisory.localeCompare(b.advisory));
  return out.sort(
    (a, b) =>
      (b.vulns[0] ? RANK[b.vulns[0].issue.severity] + 1 : 0) - (a.vulns[0] ? RANK[a.vulns[0].issue.severity] + 1 : 0) ||
      a.site.localeCompare(b.site) ||
      a.product.localeCompare(b.product),
  );
}
