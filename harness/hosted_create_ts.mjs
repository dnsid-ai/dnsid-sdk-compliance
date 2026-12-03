// Run the TypeScript configured @dnsid-ai/foundry create facade once; print the outcome.
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const sdkDir = process.env.DNSID_TS_DIR;
if (!sdkDir) throw new Error('DNSID_TS_DIR is not set');
const { create, FoundryError } = await import(pathToFileURL(join(sdkDir, 'packages/foundry/dist/index.js')).href);

let out;
try {
  const identity = await create(process.argv[2]);
  out = { ok: true, domain: identity.domain, registryStatus: identity.registryStatus ?? '', state: identity.state ?? '' };
} catch (error) {
  out = error instanceof FoundryError
    ? { ok: false, error: {
      category: error.category, resumable: error.resumable, httpStatus: error.httpStatus ?? 0,
      identityId: error.identityId ?? '', domain: error.domain ?? '', registryStatus: error.registryStatus ?? '',
      message: error.message,
    } }
    : { ok: false, error: { category: error?.constructor?.name ?? 'other', message: String(error?.message ?? error) } };
}
process.stdout.write(`${JSON.stringify(out)}\n`);
