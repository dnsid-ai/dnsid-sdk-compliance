// Test ingress for one local registry. :443 terminates TLS for the public URLs.
// :8081 is the SDK management endpoint: it logs every request and, for agents
// whose first label starts with "lost-", drops the first response to each
// distinct lifecycle POST after the registry has applied it.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer as createHttp, request } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { createSecureContext } from 'node:tls';

const api = process.env.DNSID_API;
const upstream = { hostname: 'registry', port: 8080 };

function certificate(host) {
  if (!/^[a-z0-9.-]+\.test$/.test(host)) throw new Error(`unexpected TLS host ${host}`);
  // v1 writes one certificate per host; v2 uses one test certificate for every name.
  const prefix = api === 'v1' ? `/state/certs/${createHash('sha256').update(host).digest('hex')}` : '/certs/tls';
  return createSecureContext({ cert: readFileSync(`${prefix}.pem`), key: readFileSync(`${prefix}-key.pem`) });
}

function forward(incoming, body, onResponse) {
  const outgoing = request({ ...upstream, path: incoming.url, method: incoming.method, headers: incoming.headers }, onResponse);
  outgoing.on('error', error => onResponse(null, error));
  outgoing.end(body);
}

createHttps({ SNICallback: (host, done) => { try { done(null, certificate(host)); } catch (error) { done(error); } } }, (incoming, outgoing) => {
  const chunks = [];
  incoming.on('data', chunk => chunks.push(chunk));
  incoming.on('end', () => forward(incoming, Buffer.concat(chunks), (response, error) => {
    if (error) return outgoing.writeHead(502).end(String(error));
    outgoing.writeHead(response.statusCode, response.headers);
    response.pipe(outgoing);
  }));
}).listen(443, '0.0.0.0');

const drops = { v1: [/\/events$/, /\/retire$/], v2: [/\/events$/, /\/retire$/, /^\/v2\/agent$/] }[api];
const log = [];
const seen = new Set();

function domainOf(path, body) {
  const match = path.match(/\/agent\/([^/?]+)/);
  if (match) return decodeURIComponent(match[1]);
  try { const parsed = JSON.parse(body.toString()); return parsed.fqdn ?? parsed.domain ?? ''; } catch { return ''; }
}

createHttp((incoming, outgoing) => {
  if (incoming.url === '/__proxy/log') return outgoing.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(log));
  const chunks = [];
  incoming.on('data', chunk => chunks.push(chunk));
  incoming.on('end', () => {
    const body = Buffer.concat(chunks);
    const path = incoming.url.split('?')[0];
    const entry = {
      method: incoming.method, path, domain: domainOf(path, body),
      idempotencyKey: incoming.headers['idempotency-key'] ?? null,
      bodySha256: createHash('sha256').update(body).digest('hex'), dropped: false,
    };
    log.push(entry);
    const key = `${entry.method} ${path} ${entry.bodySha256}`;
    const drop = entry.method === 'POST' && entry.domain.startsWith('lost-') && drops.some(rule => rule.test(path)) && !seen.has(key);
    if (drop) seen.add(key);
    forward(incoming, body, (response, error) => {
      if (error) return outgoing.writeHead(502).end(String(error));
      entry.status = response.statusCode;
      if (drop) {
        // The registry has answered; the client never sees it.
        entry.dropped = true;
        response.resume();
        response.on('end', () => incoming.socket.destroy());
        return;
      }
      // No keep-alive: a client may not transparently replay a request on a reused connection.
      outgoing.writeHead(response.statusCode, { ...response.headers, connection: 'close' });
      response.pipe(outgoing);
    });
  });
}).listen(8081, '0.0.0.0');
