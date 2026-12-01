// A stand-in for an issue tracker's API (GitHub's create-issue call) and for an OAuth token endpoint. It keeps what
// it was sent, so a test can assert which credential arrived: a plain token, an expired OAuth access token (answered
// 401), and the one that the refresh token bought.
import http from 'node:http';

export type TrackerCall = { method: string; path: string; authorization: string | undefined; contentType: string | undefined; body: string };

export const EXPIRED = 'expired-token';
export const FRESH = 'fresh-access';
export const JIRA_FRESH = 'jira-fresh-access';
export const LINEAR_KEY = 'lin_api_e2e_key';

export function startTracker(port: number) {
  const calls: TrackerCall[] = [];
  let next = 0;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString();
      const path = new URL(req.url ?? '/', 'http://tracker.invalid').pathname;
      calls.push({ method: req.method ?? '', path, authorization: req.headers.authorization, contentType: req.headers['content-type'], body });
      const json = (status: number, v: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(v));
      if (path === '/repos/acme/web/issues' && req.method === 'POST') {
        if (req.headers.authorization === `Bearer ${EXPIRED}`) return json(401, { message: 'Bad credentials' });
        next += 1;
        return json(201, { number: next, html_url: `http://127.0.0.1:${port}/acme/web/issues/${next}` });
      }
      if (path === '/oauth/token' && req.method === 'POST') {
        const form = new URLSearchParams(body);
        if (form.get('grant_type') === 'refresh_token' && form.get('refresh_token') === 'refresh-token-one' && form.get('client_secret') === 'client-secret-1') {
          return json(200, { access_token: FRESH, refresh_token: 'refresh-token-two', token_type: 'bearer' });
        }
        return json(400, { error: 'invalid_grant' });
      }
      // Jira Cloud's create-issue call: the expired token is refused, the fresh one gets a key.
      if (path === '/rest/api/3/issue' && req.method === 'POST') {
        if (req.headers.authorization !== `Bearer ${JIRA_FRESH}`) return json(401, { message: 'expired' });
        next += 1;
        return json(201, { key: `SEC-${next}` });
      }
      // Atlassian's token endpoint wants a JSON body, not a form.
      if (path === '/oauth/json' && req.method === 'POST') {
        let v: Record<string, unknown> = {};
        try {
          v = JSON.parse(body);
        } catch {
          return json(400, { error: 'invalid_request' });
        }
        if (v.grant_type === 'refresh_token' && v.refresh_token === 'jira-refresh-1' && v.client_secret === 'jira "secret" & more') {
          return json(200, { access_token: JIRA_FRESH, refresh_token: 'jira-refresh-2' });
        }
        return json(400, { error: 'invalid_grant' });
      }
      // Linear's GraphQL endpoint: the personal API key is sent as it is.
      if (path === '/graphql' && req.method === 'POST') {
        if (req.headers.authorization !== LINEAR_KEY) return json(401, { errors: [{ message: 'bad key' }] });
        next += 1;
        return json(200, { data: { issueCreate: { success: true, issue: { identifier: `ENG-${next}`, url: `http://127.0.0.1:${port}/eng/ENG-${next}` } } } });
      }
      json(404, { message: 'Not Found' });
    });
  });
  return new Promise<{ calls: TrackerCall[]; stop: () => Promise<void> }>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve({ calls, stop: () => new Promise((r) => server.close(() => r())) }));
  });
}
