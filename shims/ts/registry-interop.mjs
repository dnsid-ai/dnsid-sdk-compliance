// dnsid-ts registry interop shim: runs harness/registry_interop.py's ordered
// operations against one live registry and reports observed facts.
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const sdkDir = process.env.DNSID_TS_DIR;
const load = name => import(pathToFileURL(join(sdkDir, 'packages', ...name.split('/'))).href);
const { RegistryClient, awaitRegistryManagedPublication } = await load('registry/dist/index.js');
const { createJoseProfile, issueManagedIdentity, resumeManagedIssuance, rotateManagedOperationalKey, resumeManagedOperationalKeyRotation } = await load('sdk/dist/index.js');
const { createNodeIdentityManager, LocalKeyProvider } = await load('sdk/dist/node.js');
const { C2spTlogReader, createC2spTlogVerificationRegistry, createDefaultC2spBoundedResourceFetcher, parseC2spPolicyFile } = await load('log-c2sp-tlog/dist/index.js');
const { createDnsidFetch, createDefaultDnsResolver } = await load('transport/dist/index.js');

let env;
const agents = new Map();

async function until(action, seconds = 60) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const value = await action();
    if (value) return value;
    if (Date.now() > end) throw new Error('timed out waiting for the registry');
    await delay(500);
  }
}

function client(api) {
  return new RegistryClient({ baseUrl: env.registryUrl, token: env.token, ...(api ? { api } : {}) });
}

const agent = name => {
  const found = agents.get(name);
  if (!found?.registration) throw new Error(`no registration for ${name}`);
  return found;
};

function history(a) {
  // A reader keeps one verified snapshot; lifecycle checks need a new one.
  return new C2spTlogReader(a.registration.publicationConfig.logRef, {
    policy: env.policy, resourceFetcher: env.resourceFetcher, entityKey: a.entityKey, revalidate: true, allowedClockSkew: 2_000,
  }).rebuildHistory(a.registration.domain);
}

async function verifyPublication(a) {
  const { domain, publicationConfig: pub } = a.registration;
  await until(async () => (await env.dns.fetchTXT(`_dnsid.${domain}`))[0].some(r => r.strings.join('').includes(pub.logRef)));
  await awaitRegistryManagedPublication({ domain, registryClient: env.registry, identityManager: a.manager, expectedRegistration: a.registration, intervalMs: 500 });
  const verified = await a.manager.verifyLocalPublication();
  a.reader = verified.logReader;
  const jose = createJoseProfile({ domain, keyProvider: a.manager.getKeyProvider(), identityResolver: a.manager });
  const payload = new TextEncoder().encode('registry interop');
  const roundTrip = Buffer.from((await jose.verifyJWS(await jose.createJWS(payload))).payload).equals(Buffer.from(payload));
  return { status: (await env.registry.getRegistration(domain)).registryStatus, logRefMatches: verified.record.lr === pub.logRef, jwsVerified: roundTrip };
}

function stripTarget(state) {
  delete state.registryUrl;
  delete state.registryApi;
}

const ops = {
  async registry_open(req) {
    const transport = { dnsServer: req.dnsServer, caBundlePath: req.caBundle, privateAddressHosts: req.privateAddressHosts };
    const policyDocument = new TextEncoder().encode(req.policy);
    env = {
      ...req, transport,
      dns: createDefaultDnsResolver(transport), fetchPublic: createDnsidFetch(transport),
      logRegistry: await createC2spTlogVerificationRegistry({ policyDocument, transport, checkpointMaxAge: 60_000, allowedClockSkew: 2_000 }),
      policy: parseC2spPolicyFile(req.policy), resourceFetcher: createDefaultC2spBoundedResourceFetcher(transport),
    };
    env.registry = client(req.api);
    return {};
  },

  async registry_register({ name, domain, idempotencyKey }) {
    const a = agents.get(name) ?? { domain, provider: await LocalKeyProvider.generate() };
    agents.set(name, a);
    const input = { domain, name: `registry interop ${name}`, publicKeyJwk: await a.provider.signingKey() };
    const r = await env.registry.registerAgent(input, idempotencyKey);
    a.registration = r;
    return { id: r.id, domain: r.domain, registryApi: r.registryApi, registryUrl: r.registryUrl, logRefBound: Boolean(r.publicationConfig?.logRef.endsWith(`#${r.id}`)) };
  },

  async registry_status({ name, until: wanted }) {
    const domain = agents.get(name).domain;
    const read = async () => env.registry.getRegistration(domain);
    const r = wanted ? await until(async () => { const s = await read(); return s?.registryStatus === wanted && s; }) : await read();
    return r ? { found: true, id: r.id, status: r.registryStatus } : { found: false };
  },

  async registry_issue({ name }) {
    const a = agent(name);
    const pub = a.registration.publicationConfig;
    a.entityKey = (await (await env.fetchPublic(pub.ekUrl)).json()).keys[0];
    a.manager = await createNodeIdentityManager({ identity: { ...pub, domain: a.registration.domain }, transport: env.transport }, { keyProvider: a.provider, logRegistry: env.logRegistry });
    a.issuance = {
      entityKey: a.entityKey, operationalKeyProvider: a.provider, registryClient: env.registry, registration: a.registration,
      confirmationReader: env.logRegistry.newReader(pub.logRef),
      loadIssuance: async () => a.saved,
      createIssuance: async intent => { a.saved = structuredClone(intent); },
      persistIssuance: async state => { a.saved = structuredClone(state); },
      activateAcceptedIssuance: async () => {},
    };
    let threw = false;
    try {
      await issueManagedIdentity({ ...a.issuance, domain: a.registration.domain, governanceId: pub.governanceId, logReference: pub.logRef, idempotencyKey: `issue-${name}` });
    } catch (error) {
      if (error.name !== 'ManagedIssuanceSubmissionError') throw error;
      threw = true;
    }
    a.issuanceBytes = a.saved.entryBytes.slice();
    return { threw, submission: a.saved.submission?.state ?? null, activated: Boolean(a.saved.activated) };
  },

  async registry_resume_issuance({ name, legacy }) {
    const a = agent(name);
    if (legacy) stripTarget(a.saved);
    await until(async () => (await resumeManagedIssuance(a.issuance)).activated);
    return { accepted: a.saved.submission.state === 'accepted', sameBytes: Buffer.from(a.saved.entryBytes).equals(Buffer.from(a.issuanceBytes)), registryApi: a.saved.registryApi };
  },

  async registry_publication({ name }) {
    return verifyPublication(agent(name));
  },

  async registry_rotate({ name }) {
    const a = agent(name);
    a.paused = false;
    a.rotationHooks = {
      registryClient: env.registry, identityManager: a.manager, confirmationReader: a.reader,
      persistRotation: async state => { a.rotation = structuredClone(state); },
      setApplicationSigningPaused: async value => { a.paused = value; },
      setApplicationSigner: async () => {},
    };
    let threw = false;
    try {
      await rotateManagedOperationalKey({ ...a.rotationHooks, domain: a.registration.domain, logReference: a.registration.publicationConfig.logRef,
        registration: a.registration, keyProvider: a.provider, previousProviderReference: 'local', newProviderReference: 'local', idempotencyKey: `rotate-${name}` });
    } catch (error) {
      if (error.name !== 'ManagedKeyRotationSubmissionError') throw error;
      threw = true;
    }
    a.rotationBytes = a.rotation.entryBytes.slice();
    return { threw, submission: a.rotation.submission?.state ?? null, activated: Boolean(a.rotation.activated), paused: a.paused,
      signerUnchanged: (await a.provider.signingKey()).kid === a.rotation.previousKid };
  },

  async registry_resume_rotation({ name, legacy }) {
    const a = agent(name);
    if (legacy) stripTarget(a.rotation);
    await until(async () => {
      try { return (await resumeManagedOperationalKeyRotation({ ...a.rotationHooks, rotation: a.rotation, resolveKeyProvider: async () => a.provider })).activated; }
      catch (error) { if (error.name !== 'ManagedKeyRotationActivationError') throw error; return false; }
    });
    return { activated: Boolean(a.rotation.activated), paused: a.paused, signerIsNew: (await a.provider.signingKey()).kid === a.rotation.newKid,
      sameBytes: Buffer.from(a.rotation.entryBytes).equals(Buffer.from(a.rotationBytes)), registryApi: a.rotation.registryApi };
  },

  async registry_history({ name, minEvents = 0 }) {
    const events = await until(async () => { const h = await history(agent(name)); return h.length >= minEvents && h; });
    return { events: events.map(event => event.type) };
  },

  async registry_retire({ name }) {
    const { domain, id } = agent(name).registration;
    await env.registry.retireAgent(domain, id);
    return {};
  },

  async registry_revoke({ name }) {
    const { domain, id } = agent(name).registration;
    await env.registry.revokeAgent(domain, id, 'key_compromise');
    return {};
  },

  async registry_cancel({ name }) {
    const { domain, id } = agent(name).registration;
    await env.registry.cancelAgent(domain, id);
    return {};
  },

  async registry_list({ limit }) {
    const rows = [];
    const cursors = new Set();
    let cursor;
    let repeated = false;
    let overLimit = false;
    do {
      const page = await env.registry.listAgents({ limit, cursor });
      overLimit ||= page.agents.length > limit;
      rows.push(...page.agents.map(row => ({ id: row.id, domain: row.domain, status: row.status })));
      cursor = page.nextCursor;
      repeated ||= Boolean(cursor && cursors.has(cursor));
      cursors.add(cursor);
    } while (cursor && !repeated);
    return { rows, overLimit, repeatedCursor: repeated };
  },

  async registry_wrong_api() {
    await client(env.effectiveApi === 'v2' ? 'v1' : 'v2').listAgents();
    return {};
  },
};

const requests = JSON.parse(await new Promise(resolve => { let s = ''; process.stdin.on('data', d => { s += d; }); process.stdin.on('end', () => resolve(s)); }));
const results = [];
for (const req of requests) {
  try {
    results.push({ ok: true, ...(await ops[req.op](req)) });
  } catch (error) {
    results.push({ ok: false, error: error.name ?? 'Error', code: error.code ?? error.cause?.code ?? null, replaced: error.code === 'registration_replaced', message: String(error.message ?? error) });
  }
}
process.stdout.write(JSON.stringify(results));
