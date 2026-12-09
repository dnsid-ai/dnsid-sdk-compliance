// dnsid-ts compliance shim: reads a JSON array of requests on stdin, writes a
// JSON array of normalized results on stdout (see compliance-tests/README.md).
// Zero dependencies of its own — dynamically imports the built dnsid-ts dist,
// located via the DNSID_TS_DIR environment variable.
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, sign as signBytes, verify as verifyBytes } from 'node:crypto';
import process from 'node:process';
import { verifyWba } from './wba-verify.mjs';
import { verifyCheckpoint } from './checkpoint-verify.mjs';
import { verifyPrecedence } from './verification-precedence.mjs';

const sdkDir = process.env.DNSID_TS_DIR;
if (!sdkDir) {
  console.error('DNSID_TS_DIR is not set');
  process.exit(2);
}
// Monorepo layout (@dnsid-ai/protocol owns DnsIdTxtRecord and normalizeFQDN)
// first, then the pre-rename packages/core, then legacy single-package layout.
const candidates = [
  join(sdkDir, 'packages', 'protocol', 'dist', 'index.js'),
  join(sdkDir, 'packages', 'core', 'dist', 'index.js'),
  join(sdkDir, 'dist', 'index.js'),
];
const entry = candidates.find((p) => existsSync(p));
if (!entry) {
  console.error(`no built dnsid-ts entry point found; tried: ${candidates.join(', ')} — run npm ci && npm run build in ${sdkDir}`);
  process.exit(2);
}
const sdk = await import(pathToFileURL(entry).href);
const { DnsIdTxtRecord, DomainLog, IdentityManager, JWKS, jwkSignatureAlg, jwkThumbprint, normalizeFQDN, validateAgentStatus } = sdk;
const sdkFacadeEntry = join(sdkDir, 'packages', 'sdk', 'dist', 'index.js');
const sdkFacade = existsSync(sdkFacadeEntry) ? await import(pathToFileURL(sdkFacadeEntry).href) : null;
const c2spEntry = join(sdkDir, 'packages', 'log-c2sp-tlog', 'dist', 'index.js');
const c2sp = existsSync(c2spEntry) ? await import(pathToFileURL(c2spEntry).href) : null;
const httpSignaturesEntry = join(sdkDir, 'packages', 'http-signatures', 'dist', 'index.js');
const httpSignatures = existsSync(httpSignaturesEntry) ? await import(pathToFileURL(httpSignaturesEntry).href) : null;

const wbaEntry = join(sdkDir, 'packages', 'web-bot-auth', 'dist', 'index.js');
const wba = existsSync(wbaEntry) ? await import(pathToFileURL(wbaEntry).href) : null;

const optional = (v) => (v === undefined || v === '' ? null : v);

function recordJSON(r) {
  return {
    v: r.v,
    gi: optional(r.gi),
    oi: optional(r.oi), // no draft-00 support; null unless a future profile adds it
    ek: optional(r.ek),
    ku: optional(r.ku),
    lr: optional(r.lr),
    su: optional(r.su),
    sg: optional(r.sg),
    fl: optional(r.fl),
    ka: optional(r.ka),
    cu: optional(r.cu),
    unknown: Object.fromEntries(r.unknownTags ?? new Map()),
  };
}

const isNativeError = (error) =>
  [sdk.ParseError, sdk.ValidationError, sdk.ArgumentError, sdk.VerificationError, c2sp?.C2spTlogError]
    .some(type => typeof type === 'function' && error instanceof type);
const errJSON = (e) => ({
  ok: false,
  error: isNativeError(e) ? e.name : 'AdapterError',
  message: String(e?.message ?? e),
});

function fixtureKeyProvider(fixture) {
  const jwk = { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: fixture.kid, x: fixture.x };
  const privateKey = createPrivateKey({ key: { ...jwk, d: fixture.seed }, format: 'jwk' });
  const state = { signedPayload: new Uint8Array(), signCalls: 0, next: null };
  let active = { jwk, privateKey };
  return {
    jwk,
    privateKey,
    state,
    provider: {
      signingKey: async () => active.jwk,
      jwk: async () => active.jwk,
      listKeyIds: async () => [active.jwk.kid],
      sign: async (payload) => {
        if (state.next) { active = state.next; state.next = null; }
        state.signCalls += 1;
        state.signedPayload = payload;
        return signBytes(null, payload, active.privateKey);
      },
      signKey: async (_kid, payload) => signBytes(null, payload, privateKey),
      generateKey: async () => { throw new Error('not implemented'); },
      activate: async () => { throw new Error('not implemented'); },
      supersede: async () => { throw new Error('not implemented'); },
    },
  };
}

async function createTxtRecord(req) {
  const entity = req.entityKey ? fixtureKeyProvider(req.entityKey) : null;
  const operational = fixtureKeyProvider(req.sameKey ? req.entityKey : req.operationalKey);
  const manager = new IdentityManager({ identity: req.config }, { keyProvider: operational.provider, entityKeyProvider: entity?.provider });
  const record = DnsIdTxtRecord.parse(await manager.createTxtRecord());
  const signature = Buffer.from(record.sg, 'base64url');
  const payload = entity.state.signedPayload;
  return {
    ok: true,
    record: recordJSON(record),
    signedPayload: new TextDecoder().decode(payload),
    signatureSource: entity.state.signCalls === 1 && operational.state.signCalls === 0 ? 'entity' : 'other',
    signatureVerified:
      verifyBytes(null, payload, createPublicKey(entity.privateKey), signature)
      && !verifyBytes(null, payload, createPublicKey(operational.privateKey), signature),
  };
}

async function handleWba(req) {
  if (!wba) throw new Error('Web Bot Auth package is not built');
  if (req.op === 'wba_verify_request') {
    if (typeof wba.verifyWebBotAuthSignedRequest === 'function' || typeof wba.WebBotAuthProfile.prototype.verifyWebBotAuthSignedRequest === 'function') {
      return verifyWba(req, sdk, wba, sdkDir);
    }
    return { ok: false, error: 'CapabilityMissing', capability: 'wba_request_verification', message: 'SDK has signing/directory serving only' };
  }
  const key = fixtureKeyProvider(req.key);
  if (req.signingKeyChange) key.state.next = fixtureKeyProvider(req.signingKeyChange);
  const profile = req.localKu ? wba.WebBotAuthProfile.fromIdentityManager({
    config: { identity: { domain: req.domain, kuUrl: req.localKu } },
    getKeyProvider: () => key.provider,
    verifyDomain: async () => { throw new Error('unexpected identity lookup'); },
    refreshDomain: async () => { throw new Error('unexpected identity refresh'); },
  }, req.webBotAuth) : new wba.WebBotAuthProfile({ domain: req.domain, keyProvider: key.provider, webBotAuth: req.webBotAuth });
  for (const [name, value] of Object.entries(req.configMutation ?? {})) {
    if (name === 'signatureAgent') Object.assign(req.webBotAuth.signatureAgent, value);
    else req.webBotAuth[name] = value;
  }
  const raw = req.request;
  const body = raw.bodyBase64 == null ? undefined : Buffer.from(raw.bodyBase64, 'base64');
  const message = new Request(raw.url, { method: raw.method, headers: raw.headers, body });
  let output;
  if (req.operation === 'directory') {
    const response = await profile.serveHttpMessageSignaturesDirectory(message);
    output = { status: response.status, headers: Object.fromEntries(response.headers), bodyBase64: Buffer.from(await response.arrayBuffer()).toString('base64') };
  } else if (req.operation === 'request') {
    const signed = await profile.createWebBotAuthSignedRequest(message, req.options);
    output = { headers: Object.fromEntries(signed.headers), bodyBase64: signed.body === null ? null : Buffer.from(await signed.arrayBuffer()).toString('base64') };
  } else {
    throw new Error('unknown WBA operation');
  }
  return { ok: true, message: output };
}

const negotiatedMissing = { ok: false, error: 'CapabilityMissing', capability: 'negotiated_response_signatures', message: 'SDK has no negotiated response APIs' };
const fixtureBody = (value) => (value === null || value === undefined ? null : Buffer.from(value, 'base64'));

async function negotiated(req) {
  const Profile = httpSignatures?.HttpSignaturesProfile;
  if (typeof Profile?.prototype?.signRequestedHttpResponse !== 'function') return negotiatedMissing;
  const key = fixtureKeyProvider(req.key);
  const profile = new Profile({ domain: req.domain, keyProvider: key.provider, identityResolver: {} });
  const request = new Request(req.request.url, {
    method: req.request.method, headers: req.request.headers, body: fixtureBody(req.request.bodyBase64),
  });
  const responseOf = (fixture) => new Response(fixtureBody(fixture.bodyBase64), { status: fixture.status, headers: fixture.headers });
  try {
    if (req.op === 'negotiated_response_base') {
      const params = httpSignatures.parseSignatureInput(req.signature_input).get(req.label);
      if (!params) throw new Error(`signature label ${req.label} not found`);
      const base = httpSignatures.buildSignatureInput({ message: responseOf(req.response), request }, params);
      return { ok: true, value: new TextDecoder().decode(base) };
    }
    if (req.op === 'negotiated_response_prepare') {
      const signed = await profile.createSignedHttpRequest(request, {
        ...(req.label ? { label: req.label } : {}),
        responseSignature: { expectedDomain: req.expectedDomain, additionalComponents: (req.additionalComponents ?? []).map(c => ({ name: c.name, params: c.params ?? {} })) },
      });
      return { ok: true, headers: Object.fromEntries(signed.headers) };
    }
    const signed = await profile.signRequestedHttpResponse(request, responseOf(req.response));
    return { ok: true, response: { status: signed.status, headers: Object.fromEntries(signed.headers), bodyBase64: Buffer.from(await signed.arrayBuffer()).toString('base64') } };
  } catch (error) {
    if (!isNativeError(error) && !(error instanceof Error && error.message.startsWith('signature label'))) throw error;
    return { ok: false, error: 'ConformanceError', message: String(error?.message ?? error) };
  }
}

async function handle(req) {
  try {
    switch (req.op) {
      case 'wba_sign':
      case 'wba_verify_request':
        return await handleWba(req);
      case 'negotiated_response_base':
      case 'negotiated_response_prepare':
      case 'negotiated_response_sign':
        return await negotiated(req);
      case 'http_signature_base': {
        try {
          if (!httpSignatures) throw new Error('HTTP signatures package is not built');
          const message = new Request(req.request.url, {
            method: req.request.method,
            headers: req.request.headers,
          });
          const params = httpSignatures.parseSignatureInput(req.signature_input).get(req.label);
          if (!params) throw new Error(`signature label ${req.label} not found`);
          return { ok: true, value: new TextDecoder().decode(httpSignatures.buildSignatureInput(message, params)) };
        } catch (error) {
          if (!isNativeError(error)) throw error;
          return { ok: false, error: 'ConformanceError', message: String(error?.message ?? error) };
        }
      }
      case 'lifecycle_vector': return await lifecycleVector(req);
      case 'c2sp_checkpoint_vector': return await verifyCheckpoint(req.checkpointCase, c2sp, sdk);
      case 'c2sp_lifecycle_vector': return await c2spLifecycleVector(req);
      case 'c2sp_migration_vector': return await c2spMigrationVector(req.migrationCase);
      case 'c2sp_managed_trust_select': {
        try {
          if (!c2sp) throw new Error('C2SP package is not built');
          const registry = await c2sp.createDnsidManagedVerificationRegistry();
          registry.newReader(req.lr);
          return { ok: true, trustMode: 'trust-profile' };
        } catch (error) {
          if (!isNativeError(error)) throw error;
          return { ok: false, error: 'ConformanceError', message: String(error?.message ?? error) };
        }
      }
      case 'verification_precedence': return await verifyPrecedence(req, sdk);
      case 'sdk_conformance': {
        if (!sdkFacade) throw new Error('SDK package is not built');
        const value = sdkFacade.SDK_CONFORMANCE;
        return {
          ok: true,
          ...value,
          immutable: Object.isFrozen(value)
            && Object.isFrozen(value.verificationProfiles)
            && Object.isFrozen(value.logBindings)
            && Object.isFrozen(value.knownDeviations),
        };
      }
      case 'create_txt_record': return await createTxtRecord(req);
      case 'agent_status_evaluate': {
        const status = validateAgentStatus(req.status);
        return { ok: true, state: status.state, verificationAccepted: status.state === 'ACTIVE' };
      }
      case 'parse': {
        const r = DnsIdTxtRecord.parse(req.raw);
        return { ok: true, record: recordJSON(r) };
      }
      case 'canonical': {
        const r = DnsIdTxtRecord.parse(req.raw);
        return { ok: true, value: r.canonical() };
      }
      case 'roundtrip': {
        const r = DnsIdTxtRecord.parse(req.raw);
        const serialized = r.serialize();
        let r2;
        try {
          r2 = DnsIdTxtRecord.parse(serialized);
        } catch (e) {
          if (!isNativeError(e)) throw e;
          return { ok: false, error: 'RoundTripError', message: `reparse failed: ${e.message}` };
        }
        return { ok: true, record: recordJSON(r2), value: serialized };
      }
      case 'validate': {
        const r = DnsIdTxtRecord.parse(req.raw);
        r.agentFQDN = req.identity_fqdn;
        r.validate();
        return { ok: true, record: recordJSON(r) };
      }
      case 'normalize_fqdn': {
        return { ok: true, value: normalizeFQDN(req.name, true) };
      }
      case 'jwk_thumbprint': {
        return { ok: true, value: await jwkThumbprint(req.jwk) };
      }
      case 'jwk_signature_alg': {
        return { ok: true, value: jwkSignatureAlg(req.jwk) };
      }
      case 'jwks_validate': {
        new JWKS(req.jwks.keys).validate();
        return { ok: true };
      }
      case 'jwks_signing_keys': {
        const keys = new JWKS(req.jwks.keys).signingKeys();
        return { ok: true, value: keys.map((key) => key.kid ?? '') };
      }
      case 'jwks_key_by_id': {
        const key = new JWKS(req.jwks.keys).keyById(req.kid);
        return { ok: true, value: key?.kid ?? null };
      }
      default:
        return { ok: false, error: 'ShimError', message: `unknown op: ${req.op}` };
    }
  } catch (e) {
    return errJSON(e);
  }
}

const vectorKey = (label) => ({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', kid: label, x: createHash('sha256').update(label).digest().subarray(0, 32).toString('base64url') });

async function lifecycleEvent(raw, key) {
  const common = { type: raw.type, domain: raw.domain, timestamp: new Date(raw.timestamp) };
  if (raw.type === 'ISSUANCE') {
    const entity = await key(raw.initialEntityPublicKey);
    const operational = await key(raw.initialOperationalPublicKey);
    const entityThumb = raw.initialEntityThumbprint ? await key(`jwk:${raw.initialEntityThumbprint}`) : undefined;
    const operationalThumb = raw.initialOperationalThumbprint ? await key(`jwk:${raw.initialOperationalThumbprint}`) : undefined;
    return { ...common, governanceId: raw.governanceId, initialEntityPublicKey: entity?.jwk, initialEntityThumbprint: entityThumb?.thumbprint, initialOperationalPublicKey: operational?.jwk, initialOperationalThumbprint: operationalThumb?.thumbprint };
  }
  if (raw.type === 'KEY_ROTATION') {
    const previous = raw.previousOperationalThumbprint ? await key(`jwk:${raw.previousOperationalThumbprint}`) : undefined;
    const next = await key(raw.newOperationalPublicKey);
    const nextThumb = raw.newOperationalThumbprint ? await key(`jwk:${raw.newOperationalThumbprint}`) : undefined;
    return { ...common, previousOperationalThumbprint: previous?.thumbprint, newOperationalPublicKey: next?.jwk, newOperationalThumbprint: nextThumb?.thumbprint };
  }
  if (raw.type === 'REVOCATION') return { ...common, reason: raw.reason };
  if (raw.type === 'MIGRATION') return { ...common, previousLog: raw.previousLog, newLog: raw.newLog, finalEntryRef: raw.finalEntryRef };
  if (raw.type === 'DELEGATION') return { ...common, delegatee: raw.delegatee, scope: raw.scope, expiry: new Date(raw.expiry) };
  return common;
}

async function lifecycleVector(req) {
  const keys = new Map();
  const reverse = new Map();
  const key = async (ref) => {
    if (!ref) return undefined;
    const label = ref.replace(/^jwk:/, '');
    if (!keys.has(label)) {
      const jwk = vectorKey(label);
      const thumbprint = await jwkThumbprint(jwk);
      keys.set(label, { jwk, thumbprint });
      reverse.set(thumbprint, label);
    }
    return keys.get(label);
  };
  const events = await Promise.all(req.events.map((event) => lifecycleEvent(event, key)));
  const at = req.at ? new Date(req.at) : new Date(8.64e15);
  try {
    const snapshot = new DomainLog(req.domain, events).snapshotAt(at);
    return { ok: true, identityState: snapshot.historicalState, activeOperationalThumbprint: reverse.get(snapshot.activeKeyThumbprint) ?? snapshot.activeKeyThumbprint, eventCount: snapshot.events.length, inheritedEventCount: 0, governanceId: snapshot.governanceId, keyBoundAt: Math.floor(snapshot.keyBoundAt.getTime() / 1000) };
  } catch (e) {
    if (!isNativeError(e)) throw e;
    let failingEventIndex;
    for (let i = 0; i < events.length; i++) {
      try { new DomainLog(req.domain, events.slice(0, i + 1)).snapshotAt(at); }
      catch (prefixError) { if (prefixError?.errorCategory === e?.errorCategory) { failingEventIndex = i; break; } }
    }
    return { ok: false, error: 'LifecycleError', message: String(e?.message ?? e), errorCategory: e?.errorCategory, ...(failingEventIndex === undefined ? {} : { failingEventIndex }) };
  }
}

async function c2spMigrationVector(req) {
  const readers = new Map();
  for (const [index, log] of req.logs.entries()) {
    readers.set(log.lr, new c2sp.C2spTlogReader(log.lr, {
      policy: c2sp.parseC2spPolicyFile(log.policy),
      entityKey: req.entityJwk,
      // Fixture clocks are historical; freshness is covered by separate vectors.
      checkpointMaxAge: 10 ** 13,
      migrationLimits: index === req.target && req.maxDepth ? { maxDepth: req.maxDepth } : undefined,
      migrationReaderFactory: lr => readers.get(lr),
      streamSource: { load: async () => ({
        checkpoint: c2sp.parseCheckpoint(log.checkpoint), complete: true,
        entries: log.entries.map(item => ({ index: item.index, bytes: Buffer.from(item.entry, 'base64url') })),
      }) },
    }));
  }
  const lr = req.logs[req.target].lr;
  const target = readers.get(lr);
  let events;
  try { events = await target.rebuildHistory(req.domain); }
  catch (error) {
    if (!isNativeError(error)) throw error;
    return { ok: false, error: 'LifecycleError', message: error.message };
  }
  const out = { ok: true, eventCount: events.length };
  try { out.keyTimestamp = Math.floor((await target.keyTimestamp(req.domain, req.operationalThumbprint)).getTime() / 1000); }
  catch (error) { if (!isNativeError(error)) throw error; out.keyTimestamp = `error: ${error.message}`; }
  try { out.loggedState = (await target.verifyNonRevocation(req.domain, new Date(req.at * 1000))).loggedState; }
  catch (error) { if (!isNativeError(error)) throw error; out.loggedState = `error: ${error.message}`; }
  try { await target.verifyNonRevocation(req.domain, new Date(req.beforeGenesis * 1000)); out.beforeGenesisRejected = false; }
  catch (error) { if (!isNativeError(error)) throw error; out.beforeGenesisRejected = true; }
  try { out.cutoffEventCount = (await target.rebuildHistoryThrough(req.domain, `${lr}@0`)).priorHistory.length; }
  catch (error) { if (!isNativeError(error)) throw error; out.cutoffEventCount = `error: ${error.message}`; }
  return out;
}

async function c2spLifecycleVector(req) {
  if (!c2sp) return { ok: false, error: 'ShimError', message: 'C2SP package is not built' };
  const policy = c2sp.parseC2spPolicyFile(req.policy);
  const parsed = c2sp.parseC2spTlogLr(req.lr);
  try {
    const checkpoint = c2sp.parseCheckpoint(req.checkpoint);
    c2sp.enforceCheckpointPolicy(checkpoint, parsed.origin, policy, parsed.scope, req.checkpointIntegrationTimeMs);
    if (!req.completeThroughCheckpoint) {
      const reader = new c2sp.C2spTlogReader(req.lr, {
        policy, entityKey: req.entityJwk,
        streamSource: { load: async () => ({
          checkpoint, complete: false,
          entries: req.entries.map(item => ({ index: item.index, bytes: Buffer.from(item.entry, 'base64url') })),
        }) },
      });
      await reader.rebuildHistory(req.domain);
    }
  } catch (error) {
    if (!isNativeError(error)) throw error;
    return { ok: false, error: 'LifecycleError', message: error.message, errorCategory: error.errorCategory ?? 'INVALID_EVIDENCE' };
  }
  const effects = new Map();
  const entries = [];
  for (const item of req.entries) {
    const bytes = Buffer.from(item.entry, 'base64url');
    const proof = Buffer.from(item.proof, 'base64url').toString('utf8');
    let verifiedProof;
    try {
      verifiedProof = c2sp.verifyC2spTlogProof(
        bytes,
        proof,
        policy,
        parsed.origin,
        parsed.scope,
        req.checkpointIntegrationTimeMs,
      );
    } catch (error) {
      if (!(error instanceof c2sp.C2spTlogError)) throw error;
      continue;
    }
    if (verifiedProof.index !== item.index) continue;
    entries.push({ index: item.index, bytes });
    effects.set(item.index, item.effectId);
  }
  const entityKey = req.entityJwk;
  const operationalKey = req.operationalJwk;
  const priorEvent = { type: 'ISSUANCE', domain: req.domain, governanceId: 'example', timestamp: new Date(0), initialEntityPublicKey: entityKey, initialEntityThumbprint: await jwkThumbprint(entityKey), initialOperationalPublicKey: operationalKey, initialOperationalThumbprint: await jwkThumbprint(operationalKey) };
  const verifyMigration = req.priorHistoryVerified === undefined || req.priorHistoryVerified === null ? undefined : async () => {
    if (!req.priorHistoryVerified) throw new Error('prior migration history unavailable');
    return { entityKey, activeOperationalKey: operationalKey, priorEvents: [priorEvent] };
  };
  const options = { scope: 'public', logOrigin: parsed.origin, streamId: parsed.streamId, lr: req.lr, signerKey: entityKey, checkpointIntegrationTimeMs: req.checkpointIntegrationTimeMs, verifyMigration };
  try {
    const selected = await c2sp.verifyStreamLifecycle(entries, req.domain, options);
    const appliedIndexes = selected.map((item) => item.index);
    const appliedEffectIds = appliedIndexes.map((index) => effects.get(index));
    const ignored = req.entries.filter(item => !appliedIndexes.includes(item.index)).map(item => item.index);
    const out = { ok: true, appliedEffectIds, ignoredCandidateIndexes: ignored.sort((a, b) => a - b) };
    const last = selected.at(-1)?.event.type;
    if (last === 'REVOCATION') out.identityState = 'REVOKED';
    if (last === 'RETIREMENT') out.identityState = 'RETIRED';
    if (selected[0]?.event.type === 'MIGRATION') out.stitchedEffectIds = [...req.priorAppliedEffectIds, ...appliedEffectIds];
    return out;
  } catch (e) {
    if (!isNativeError(e)) throw e;
    let failingCandidateIndex = e?.failingCandidateIndex;
    if (failingCandidateIndex === undefined) {
      for (let i = 0; i < entries.length; i++) {
        try { await c2sp.verifyStreamLifecycle(entries.slice(0, i + 1), req.domain, options); }
        catch (prefixError) { if ((prefixError?.errorCategory ?? 'INVALID_MIGRATION') === (e?.errorCategory ?? 'INVALID_MIGRATION')) { failingCandidateIndex = entries[i].index; break; } }
      }
    }
    return { ok: false, error: 'LifecycleError', message: String(e?.message ?? e), errorCategory: e?.errorCategory ?? 'INVALID_MIGRATION', ...(failingCandidateIndex === undefined ? {} : { failingCandidateIndex }) };
  }
}

let input = '';
for await (const chunk of process.stdin) input += chunk;
const requests = JSON.parse(input);
// WBA cases temporarily replace native clock and dial dependencies.
const results = [];
for (const request of requests) results.push(await handle(request));
process.stdout.write(JSON.stringify(results) + '\n');
