// Native management adapter. The script supplies inputs, not expected verdicts.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createPrivateKey, sign, createHash } from 'node:crypto';

const directory = process.env.DNSID_TS_DIR;
const requests = JSON.parse(readFileSync(0, 'utf8'));
const missing = message => ({ ok: false, error: 'CapabilityMissing', capability: 'registry_management', message });
const adapterError = error => ({ ok: false, error: 'AdapterError', message: `${error?.name}: ${error?.message ?? error}` });
const decode = value => Buffer.from(value, 'base64url');
const hash = value => createHash('sha256').update(value).digest('hex');
const load = async name => {
  const path = join(directory, 'packages', name, 'dist', 'index.js');
  if (existsSync(path)) return import(pathToFileURL(path).href);
  if (existsSync(join(directory, 'packages', name))) throw new Error(`${name} is not built; rebuild the selected SDK checkout`);
  return null;
};
const protocol = await load('protocol');
const registry = await load('registry');
const c2sp = await load('log-c2sp-tlog');
const sdk = await load('sdk');
const nativeTypes = [protocol?.ArgumentError, protocol?.ValidationError, protocol?.VerificationError,
  registry?.UnsupportedRegistry, registry?.RegistrationError, registry?.RegistryRequestError,
  registry?.PreparedEventSubmissionError, c2sp?.C2spTlogError].filter(type => typeof type === 'function');
const native = error => nativeTypes.some(type => error instanceof type);
const message = error => [error?.message, error?.cause?.message].filter(Boolean).join(' <- ');

class Provider {
  constructor(fixtures) {
    this.keys = new Map(fixtures.map(item => [item.kid, { jwk: item.public,
      privateKey: createPrivateKey({ key: { ...item.public, d: item.seed }, format: 'jwk' }) }]));
    this.active = fixtures[0].kid;
    this.next = fixtures.at(-1).kid;
    this.retired = new Set();
    this.generations = this.signCalls = 0;
  }
  async signingKey() { return this.keys.get(this.active).jwk; }
  async jwk(kid = this.active) { return this.keys.get(kid).jwk; }
  async listKeyIds() { return [...this.keys.keys()].filter(kid => !this.retired.has(kid)); }
  async sign(payload) { return this.signKey(this.active, payload); }
  async signKey(kid, payload) { this.signCalls++; return sign(null, payload, this.keys.get(kid).privateKey); }
  async generateKey() { this.generations++; return this.next; }
  async activate(kid) { this.active = kid; }
  async supersede(kid) { this.retired.add(kid); }
}

class RegistryCase {
  constructor(request) {
    this.script = request.registryCase;
    this.f = request.registryFixtures;
    this.requests = []; this.posts = []; this.savedEntries = []; this.nativeErrors = []; this.submissionKeys = [];
    this.preparations = this.submissions = 0;
    this.saved = undefined;
    this.blocked = this.script.workflow !== 'rotation';
    this.step = {};
    this.lastError = 'none';
    this.allPostsMatch = true;
    this.activationDurableBeforeUnblock = true;
  }
  client(config) {
    return new registry.RegistryClient({ baseUrl: config.registryUrl, api: config.api,
      token: 'disposable-registry-token', fetch: this.fetch.bind(this) });
  }
  async fetch(input, init = {}) {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    this.requests.push(`${request.method} ${path}`);
    let reply;
    if (this.script.kind === 'client') {
      reply = request.method === 'GET' && this.script.operation === 'register'
        ? this.script.detailReply ?? this.script.reply ?? { status: 404 }
        : this.script.reply ?? { status: 404 };
    } else if (path.endsWith('/prepare')) {
      this.preparations++;
      const key = this.script.workflow === 'issuance' ? 'partialIssuance' : 'partialRotation';
      return new Response(decode(this.f[key]), { status: 200, headers: { 'content-type': 'application/json' } });
    } else if (path.endsWith('/events')) {
      this.submissions++;
      this.submissionKeys.push(request.headers.get('idempotency-key') ?? '');
      const bytes = Buffer.from(await request.arrayBuffer());
      this.posts.push(bytes);
      this.allPostsMatch &&= !!this.saved?.entryBytes && bytes.equals(Buffer.from(this.saved.entryBytes)) && this.blocked;
      const response = this.step.submissionResponse ?? this.script.submissionResponse ?? 'ack';
      if (response === 'lost') throw new TypeError('fixture lost response');
      if (response === 'wrong_state') return Response.json({ error: 'wrong_state', code: 'wrong_state' }, { status: 409 });
      const body = { state: 'submitting', entry_hash: hash(bytes) };
      if (response === 'accepted') {
        const index = this.script.workflow === 'rotation' ? 1 : 0;
        Object.assign(body, { state: 'accepted', index, lr: `${this.f.lr}@${index}`, key_id: this.f.keys[index + 1].kid });
      }
      return Response.json(body, { status: response === 'accepted' ? 200 : 202 });
    } else {
      const body = structuredClone(this.f.detail);
      if (this.step.replacement) body.publication_config.log_ref = `${this.f.lr.split('#')[0]}#IiIiIiIiIiIiIiIiIiIiIg`;
      reply = { status: this.step.managementStatus ?? 200, body };
    }
    if (reply.transportError) throw new TypeError('fixture lost response');
    // Model fetch's automatic follow so a missing redirect guard cannot pass.
    if ([301, 302, 303, 307, 308].includes(reply.status) && reply.headers?.location && request.redirect === 'follow') {
      this.requests.push(`${request.method} ${new URL(reply.headers.location, request.url).pathname}`);
      return Response.json({ error: 'fixture_redirect_target' }, { status: 404 });
    }
    return Response.json(reply.body ?? { error: 'fixture_error', code: 'fixture_error' }, { status: reply.status ?? 404, headers: reply.headers });
  }
  note(error) {
    if (!native(error)) throw error;
    this.lastError = 'native'; this.nativeErrors.push(message(error));
  }
  async run() {
    if (!registry?.RegistryClient || !('api' in this.client({ registryUrl: this.f.registryUrl, api: 'v2' }))) {
      return missing('dual registry APIs are unavailable');
    }
    if (this.script.kind === 'client') return this.basic();
    if (!c2sp?.C2spTlogReader?.prototype.confirmSubmission) return missing('proof-backed submission confirmation is unavailable');
    if (this.script.kind === 'confirmation') return this.confirmation();
    if (!sdk?.issueManagedIdentity || !sdk?.rotateManagedOperationalKey) return missing('managed lifecycle APIs are unavailable');
    return this.workflow();
  }
  async basic() {
    const out = { ok: true };
    try {
      const client = this.client(this.script.config), domain = this.f.domain;
      switch (this.script.operation) {
        case 'detail': await client.getRegistration(domain); break;
        case 'register': await client.registerAgent({ managed: true, name: 'agent', publicKeyJwk: this.f.keys[1].public, ...this.script.registrationInput }, this.script.idempotencyKey); break;
        case 'live': await client.registerLiveAgent({ name: 'agent', publicKeyJwk: this.f.keys[1].public }, 'fixture-create'); break;
        case 'onboarding': await client.getOrganizationOnboarding(); break;
        case 'revoke': await client.revokeAgent(domain, domain, 'owner_request'); break;
        case 'retire': await client.retireAgent(domain, domain); break;
        case 'cancel': await client.cancelAgent(domain); break;
        case 'unregister': await client.unregisterAgent(domain); break;
        case 'publish_signature': await client.submitIdentityRecordSignature(domain, { signature: 'AA' }); break;
        default: throw new Error(`unknown fixture operation ${this.script.operation}`);
      }
    } catch (error) {
      this.note(error);
      out.message = message(error);
      out.creationKnown = !!error.creation;
      out.creationTarget = { registryUrl: error.registryUrl ?? '', api: error.registryApi ?? '' };
    }
    return { ...out, requests: this.requests, lastError: this.lastError };
  }
  evidence() {
    const name = this.step.evidence ?? this.script.evidence ?? 'pending';
    if (name === 'invalid_checkpoint') return this.f.evidence.invalid;
    if (name === 'same_id_different_bytes') return this.f.evidence.alternate;
    if (name === 'included' || name === 'wrong_stream') return this.script.workflow === 'rotation' ? this.f.evidence.rotation : this.f.evidence.genesis;
    if (name === 'later_head') return this.script.workflow === 'rotation' ? this.f.evidence.later : this.f.evidence.rotation;
    return this.script.workflow === 'rotation' ? this.f.evidence.genesis : this.f.evidence.empty;
  }
  reader(lr = this.f.lr) {
    const source = {
      loadCheckpoint: async () => c2sp.parseCheckpoint(this.evidence().checkpoint),
      load: async () => {
        const raw = this.evidence();
        return { checkpoint: c2sp.parseCheckpoint(raw.checkpoint), complete: true,
          entries: raw.entries.map(item => ({ index: item.index, bytes: decode(item.entry) })) };
      },
    };
    const raw = this.evidence();
    return new c2sp.C2spTlogReader(lr, { policy: c2sp.parseC2spPolicyFile(raw.policy), streamSource: source,
      entityKey: raw.entityJwk, checkpointMaxAge: 60_000 });
  }
  async confirmation() {
    const bytes = decode(this.script.evidence === 'same_id_different_bytes' ? this.f.es256Original : this.f.issuance);
    const lr = this.script.evidence === 'wrong_stream' ? `${this.f.lr.split('#')[0]}#IiIiIiIiIiIiIiIiIiIiIg` : this.f.lr;
    const reader = this.reader(lr);
    const confirmations = [];
    for (let i = 0; i < (this.script.repeats ?? 1); i++) {
      let confirmed = false;
      try { confirmed = !!await reader.confirmSubmission(this.f.domain, bytes); }
      catch (error) { this.note(error); }
      confirmations.push(confirmed);
    }
    return { ok: true, confirmed: confirmations.at(-1) ?? false, confirmations, lastError: this.lastError };
  }
  persist(state) {
    this.saved = structuredClone(state);
    if (state.entryBytes) this.savedEntries.push(Buffer.from(state.entryBytes));
  }
  wrap(client) {
    if (!this.script.wrapped) return client;
    return { api: this.script.missingTarget ? undefined : client.api,
      baseUrl: this.script.missingTarget ? undefined : client.baseUrl,
      getRegistration: client.getRegistration.bind(client), prepareIssuance: client.prepareIssuance.bind(client),
      prepareKeyRotation: client.prepareKeyRotation.bind(client), submitPreparedEvent: client.submitPreparedEvent.bind(client) };
  }
  registration() {
    return { id: this.f.domain, domain: this.f.domain, registryUrl: this.f.registryUrl, registryApi: this.script.config.api ?? 'v1',
      publicationAuthority: 'registry', publicationConfig: registry.publicationConfigFromResponse(this.f.detail.publication_config) };
  }
  async workflow() {
    this.provider = new Provider(this.f.keys.slice(1));
    this.entity = new Provider(this.f.keys.slice(0, 1));
    const snapshots = [], resumeRequests = [];
    let signedAfterBegin = 0;
    for (this.step of this.script.steps) {
      this.lastError = 'none';
      const config = { ...this.script.config, ...Object.fromEntries(['registryUrl', 'api'].filter(key => key in this.step).map(key => [key, this.step[key]])) };
      const before = this.requests.length;
      try {
        // Fresh readers and managers model a process restart; only saved state and keys survive.
        const reader = this.reader(this.step.logReference ?? this.f.lr);
        const registryClient = this.wrap(this.client(config));
        const common = { registryClient, registration: this.registration(),
          confirmationReader: this.step.confirmation === false ? undefined : reader };
        if (this.script.workflow === 'issuance') {
          const options = { ...common, domain: this.f.domain, governanceId: this.f.governanceId,
            entityKey: this.f.keys[0].public, operationalKeyProvider: this.provider,
            idempotencyKey: 'fixture-operation', logReference: this.step.logReference ?? this.f.lr,
            loadIssuance: async () => structuredClone(this.saved),
            createIssuance: async state => { if (this.saved) return structuredClone(this.saved); this.persist(state); },
            persistIssuance: async state => this.persist(state),
            // Issuance readiness remains application-owned and unavailable in these recovery cases.
            activateAcceptedIssuance: async () => { throw new protocol.VerificationError('fixture publication pending', { code: protocol.VerificationCode.LogError }); } };
          if (this.step.action === 'begin') await sdk.issueManagedIdentity(options);
          else await sdk.resumeManagedIssuance(options);
        } else {
          const options = { ...common, domain: this.f.domain, logReference: this.step.logReference ?? this.f.lr,
            keyProvider: this.provider, previousProviderReference: 'fixture-kms', newProviderReference: 'fixture-kms',
            idempotencyKey: 'fixture-operation', identityManager: await this.manager(reader),
            persistRotation: async state => this.persist(state),
            setApplicationSigningPaused: async value => {
              if (!value) this.activationDurableBeforeUnblock &&= !!this.saved?.activated && this.saved?.submission?.state === 'accepted';
              this.blocked = value;
            }, setApplicationSigner: async () => {} };
          if (this.step.action === 'begin') await sdk.rotateManagedOperationalKey(options);
          else await sdk.resumeManagedOperationalKeyRotation({ ...options, rotation: structuredClone(this.saved), resolveKeyProvider: async () => this.provider });
        }
      } catch (error) { this.note(error); }
      if (this.step.action === 'begin') signedAfterBegin = this.provider.signCalls;
      else resumeRequests.push(this.requests.length - before);
      snapshots.push({ persisted: !!this.saved, accepted: this.saved?.submission?.state === 'accepted',
        activated: !!this.saved?.activated, blocked: this.blocked });
    }
    return { ok: true, snapshots, lastError: this.lastError, nativeErrors: this.nativeErrors,
      preparations: this.preparations, submissions: this.submissions, keyGenerations: this.provider.generations,
      resumeRequests, submissionKeys: this.submissionKeys, signedAgain: this.provider.signCalls !== signedAfterBegin,
      entryStable: new Set(this.savedEntries.map(value => value.toString('base64'))).size <= 1,
      allPostsMatchSaved: this.allPostsMatch && new Set(this.posts.map(value => value.toString('base64'))).size <= 1,
      activationDurableBeforeUnblock: this.activationDurableBeforeUnblock };
  }
  async manager(reader) {
    const logs = new protocol.LogRegistry();
    logs.register('c2sp-tlog', () => reader);
    const config = { identity: { domain: this.f.domain, governanceId: this.f.governanceId,
      logRef: this.step.logReference ?? this.f.lr, ekUrl: 'https://example.test/ek', kuUrl: 'https://agent.example/ku', statusUrl: 'https://agent.example/su' } };
    const manager = new protocol.IdentityManager(config, { keyProvider: this.provider, entityKeyProvider: this.entity, logRegistry: logs,
      dnsResolver: { fetchTXT: async name => {
        if (name !== '_dnsid.agent.example') throw new Error(`unexpected fixture DNS request ${name}`);
        return [[{ strings: [await manager.createTxtRecord()], ttl: 60 }], 'UNKNOWN'];
      } },
      fetchJson: async url => {
        let body;
        if (url === 'https://example.test/ek') body = { keys: [this.f.keys[0].public] };
        else if (url === 'https://agent.example/ku') body = { keys: [this.f.keys[this.step.publication === 'new' ? 2 : 1].public] };
        else if (url === 'https://agent.example/su') body = { state: 'ACTIVE', lastTransitionAt: '2026-06-23T00:00:00Z' };
        else throw new Error(`unexpected fixture public request ${url}`);
        return { data: body, tlsCert: { notAfter: new Date('2099-01-01T00:00:00Z'), san: [new URL(url).hostname] } };
      } });
    return manager;
  }
}

const results = [];
for (const request of requests) {
  const previousNow = Date.now;
  try {
    Date.now = () => request.registryFixtures.nowMs;
    results.push(await new RegistryCase(request).run());
  } catch (error) { results.push(adapterError(error)); }
  finally { Date.now = previousNow; }
}
process.stdout.write(JSON.stringify(results));
