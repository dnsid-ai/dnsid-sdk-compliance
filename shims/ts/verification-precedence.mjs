// Inject dependency outcomes, never a verifier verdict or a precedence decision.
import { generateKeyPairSync, sign } from 'node:crypto';
import { setImmediate as nextTurn } from 'node:timers/promises';

function deferred() {
  let done;
  const state = { resolved: false, promise: new Promise(resolve => { done = resolve; }) };
  state.resolve = () => { state.resolved = true; done(); };
  return state;
}

export async function verifyPrecedence(req, sdk) {
  const { IdentityManager, DnsIdTxtRecord, DNSSECState, LogRegistry,
    InMemoryIdentityCache, VerificationCode: Code, VerificationError } = sdk;
  const domain = 'agent.example.com';
  const pair = () => {
    const keys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return { ...keys, jwk: { ...keys.publicKey.export({ format: 'jwk' }), alg: 'ES256', use: 'sig' } };
  };
  const entity = pair(), operational = pair();
  entity.jwk.kid = 'entity';
  operational.jwk.kid = 'operational';
  const record = new DnsIdTxtRecord();
  Object.assign(record, { v: 'dnsid-draft-01', agentFQDN: domain, gi: domain,
    ek: `https://${domain}/ek`, ku: `https://${domain}/ku`, su: `https://${domain}/status`,
    lr: 'testlog:precedence', ka: '24h' });
  record.sg = sign('sha256', Buffer.from(record.canonical()), { key: entity.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  const cert = { notAfter: new Date(Date.now() + 86400000), san: [domain] };
  const delivered = { identity: deferred(), status: deferred() };
  const statusStarted = deferred();
  const olderStarted = deferred(), olderRelease = deferred();
  let olderWorker, startOlder = false;
  const controller = new AbortController();
  let testing = false, statusFetched = false, watchdogExpired = false, cancelledAt;
  const error = (code, transient = false, httpStatus) => new VerificationError(`injected ${req.identity}`, { code, transient, httpStatus });
  async function gate(branch) {
    if (!testing) return;
    if (branch !== req.first) {
      await delivered[req.first].promise;
      // Drain the first branch's promise continuations before delivering its sibling.
      await nextTurn();
    }
  }
  function identityFailure() {
    if (req.identity.startsWith('http-')) throw error(Code.HTTPError, false, Number(req.identity.slice(5)));
    if (req.identity === 'timeout') throw error(Code.JWKSUnavailable, true);
    if (req.identity === 'tls') throw error(Code.TLSError);
    if (req.identity === 'policy') throw error(Code.FetchPolicyDenied);
  }
  const reader = {
    async verifyBilateralBinding() {
      if (testing && req.identity.startsWith('log-')) {
        await gate('identity');
        delivered.identity.resolve();
        throw error(Code.LogError, req.identity === 'log-unavailable');
      }
      return { initialOperationalThumbprint: 'initial' };
    },
    async verifyOperationalContinuity() {},
    async keyTimestamp() {
      if (testing && req.identity === 'key-age') {
        await gate('identity');
        delivered.identity.resolve();
        return new Date(Date.now() - 172800000);
      }
      return new Date();
    },
  };
  const registry = new LogRegistry();
  registry.register('testlog', () => reader);
  const cacheKeys = new Set();
  const cache = new InMemoryIdentityCache();
  const put = cache.put.bind(cache);
  cache.put = (key, result) => { cacheKeys.add(key); put(key, result); };
  const cachedActive = () => [...cacheKeys].some(key => cache.get(key) != null);
  const manager = new IdentityManager({ verification: { statusCheckInterval: req.olderWorker ? 0 : 300 } }, {
    cache, logRegistry: registry,
    dnsResolver: { async fetchTXT() { return [[{ strings: [record.serialize()], ttl: 300 }], DNSSECState.UNSIGNED]; } },
    async fetchJson(url, opts) {
      if (url === record.ek) {
        if (testing && req.identity === 'ek-http-410') throw error(Code.HTTPError, false, 410);
        return { data: { keys: [entity.jwk] }, tlsCert: cert };
      }
      if (url === record.su) {
        if (startOlder && !testing) {
          olderStarted.resolve();
          await olderRelease.promise;
          return { data: { state: 'ACTIVE', lastTransitionAt: new Date().toISOString() }, tlsCert: cert };
        }
        if (testing) {
          statusFetched = true;
          statusStarted.resolve();
          await gate('status');
          if (req.status === 'blocked') {
            await new Promise(resolve => {
              if (opts.signal.aborted) resolve();
              else opts.signal.addEventListener('abort', resolve, { once: true });
            });
            throw error(Code.StatusUnavailable, true);
          }
          delivered.status.resolve();
          if (req.status === 'unavailable') throw error(Code.StatusUnavailable, true);
        }
        const state = testing ? req.status : 'ACTIVE';
        const data = { state, lastTransitionAt: new Date(Date.now() - 1000).toISOString() };
        if (state === 'REVOKED') data.revocationReason = 'keyCompromise';
        if (state === 'malformed') delete data.lastTransitionAt;
        if (state === 'stale') data.lastTransitionAt = new Date(Date.now() + 86400000).toISOString();
        return { data, tlsCert: cert };
      }
      if (url !== record.ku) throw new Error(`unexpected URL ${url}`);
      if (testing && !req.identity.startsWith('log-') && req.identity !== 'key-age') {
        await gate('identity');
        delivered.identity.resolve();
        identityFailure();
      }
      return { data: { keys: testing && req.identity === 'invalid-keys' ? [] : [operational.jwk] }, tlsCert: cert };
    },
  });
  const watchdog = setTimeout(() => { watchdogExpired = true; controller.abort(); }, 3000);
  try {
    if (req.operation === 'refresh') {
      try { await manager.verifyDomain(domain); }
      catch (e) { throw new Error(`warm-up failed: ${e}`); }
    }
    if (req.olderWorker) {
      startOlder = true;
      olderWorker = manager.verifyDomain(domain).then(() => null, e => e);
      await olderStarted.promise;
    }
    testing = true;
    if (req.identity === 'signature') {
      const signature = Buffer.from(record.sg, 'base64url');
      signature[0] ^= 1;
      record.sg = signature.toString('base64url');
    }
    if (req.stop === 'cancel') {
      Promise.all([delivered.identity.promise, statusStarted.promise]).then(async () => {
        await nextTurn();
        cancelledAt = performance.now();
        controller.abort();
      });
    }
    const options = { signal: controller.signal, timeoutMs: req.stop === 'deadline' ? 500 : 2500 };
    const invokedAt = performance.now();
    try {
      if (req.operation === 'refresh') await manager.refreshDomain(domain, undefined, options);
      else await manager.verifyDomain(domain, undefined, options);
      return { ok: true, statusFetched, cachedActive: cachedActive() };
    } catch (e) {
      olderRelease.resolve();
      if (olderWorker) {
        const olderError = await olderWorker;
        if (olderError && !(olderError instanceof VerificationError)) throw olderError;
      }
      if (watchdogExpired || !(e instanceof VerificationError)) throw e;
      return { ok: false, error: 'VerificationError', code: e.code,
      message: e.message, transient: e.transient, agentState: e.agentState ?? null, httpStatus: e.httpStatus ?? null,
      statusFetched, cachedActive: cachedActive(), identityDelivered: delivered.identity.resolved,
      callerCancelled: controller.signal.aborted && !watchdogExpired,
      invocationEnded: controller.signal.aborted || performance.now() - invokedAt >= options.timeoutMs,
      withinBudget: performance.now() - (cancelledAt ?? invokedAt) <= (cancelledAt ? 250 : options.timeoutMs + 250) };
    }
  } catch (e) {
    return { ok: false, error: 'AdapterError', message: String(e?.stack ?? e) };
  } finally {
    olderRelease.resolve();
    controller.abort();
    clearTimeout(watchdog);
    delivered.identity.resolve();
    delivered.status.resolve();
    await nextTurn();
  }
}
