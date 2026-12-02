# Registry API compatibility review

What this change does: The Go branch adds explicit selection of the open server's
`/v2` management API while retaining `/api/v1` by default. It preserves exact
submission bytes and adds proof-backed recovery for the server's asynchronous
journal, without changing DNSid verification trust.

## Reviewed sources

| Repository | Branch | Commit |
|---|---|---|
| dnsid-go | `feat/alternate-registry-v2` | `9152838996fa3f85a0c7fa841d4430c38072b24e` |
| server | `main` | `96c085c60b84ea60400350033214acee5453dc8d` |
| dnsid | `fix/3958-agent-discovery-algorithms` | `ce0409a266763ef66198d76b3b6988cc631f7060` |
| SDK design before this update | | `3161546d523442865ede302fcb976c6e0f1a9a0f` |

The implementation range is `1b27f4b..9152838` in dnsid-go: commits `110ce89` and
`9152838`. This is a focused source review, not a new SDK coverage baseline.
Paths and line numbers below refer to that Go commit. The existing server
interoperability test was read, not executed. Scale assumptions are long-lived
registrations, application restarts, same-name replacement, and shared logs that
grow beyond the small interoperability fixture; no throughput was measured.

## Choices to retain

- Explicit `v1`/`v2` management selection, with no probing, prefix fallback, or
  inference of verification trust. These values identify API contracts, not
  successive DNSid protocol versions.
- Rejection of redirects, unsupported selectors, keyed creation on the open
  server, and unsupported product workflows. A field silently ignored by the
  server must not become a false SDK guarantee.
- Blocking open-server revoke, retire, cancel, and unregister. Its `id` is a
  reusable FQDN, so a delayed mutation can otherwise affect a replacement.
- Exact-byte proof verification, including after head advancement or name reuse.
  Matching logical event IDs do not prove acceptance of different signatures.
- Persisting confirmation mode and observing acknowledged journaled submissions
  without posting again. Current publication checks and durable local activation
  remain separate from historical log acceptance.
- Keeping the real server interoperability check outside the default SDK module.
  It covers restart, lost responses, later heads, name reuse, and token auth with
  local TLS/SQLite/Tessera, but does not establish public deployment readiness.

## Must fix

1. **Injected wrappers can remove the required confirmation check**
   (`dnsid-go/log/c2sptlog/managed_confirmation.go:28-38`,
   `dnsid-go/registry.go:486-490`, `dnsid-go/foundry/foundry.go:64-73`).
   - What this is: Managed coordinators discover `v2` through an optional `API()`
     method, outside the required prepared-event interface. Foundry uses the same
     optional check for injected clients.
   - Problem: A wrapper embedding only `RegistryPreparedEventClient` hides
     `API()`. A new `v2` operation can start without confirmation, receive 202,
     and later resubmit after its entry is no longer the head. `wrong_state` then
     becomes terminal rejection through the ordinary error classifier rather
     than proof recovery. Existing saved polling mode protects later resumes
     only when that mode was selected initially.
   - Fix: Require the effective management contract in the injected workflow
     dependency or explicit construction context. Validate it before preparation
     or key generation; do not treat a missing optional method as `v1`.
   - If we skip it: A logging, retry, or test wrapper changes recovery semantics
     and can leave an included operation permanently blocked.

2. **Managed recovery does not bind the registry URL and API**
   (`dnsid-go/log/c2sptlog/managed_issuance.go:19-35,190-232`,
   `dnsid-go/log/c2sptlog/managed_rotation.go:20-34,265-309`).
   - What this is: Registration results/errors save the management target, but
     managed issuance and rotation state save only domain, log/key bindings,
     bytes, and a polling boolean. Resume takes a new registry dependency.
   - Problem: After a deployment URL or API change, resume can send an old
     operation to another management endpoint. The saved polling flag does not
     validate that target or distinguish its submission contract. Entry/log
     validation protects signed content, but not the destination of the request.
   - Fix: Persist the resolved URL/API and original registration binding with
     each operation, or require an equally durable enclosing registration
     context. Compare injected dependencies with it before any resume request.
   - If we skip it: Restarts can disclose old operation data to the wrong
     endpoint or apply the wrong recovery contract to an unresolved operation.

## Should fix

3. **A management outage prevents independent log confirmation**
   (`dnsid-go/log/c2sptlog/managed_confirmation.go:91-103`).
   - What this is: Every confirmation attempt reads management status before
     looking for the persisted entry in its original stream.
   - Problem: A 401, 503, timeout, or missing detail object returns immediately,
     even when the independently trusted log already proves the exact bytes.
     The response's head is not actually used to locate the entry.
   - Fix: Make management status an optional hint. Preserve its error for
     diagnostics, but permit independent proof verification; never retry the
     management request anonymously. Current publication still needs its own
     checks before activation.
   - If we skip it: Expired management credentials or an API outage unnecessarily
     prevent recovery of historical inclusion and can prolong a signing pause.

4. **Confirmation scans the whole log on every poll**
   (`dnsid-go/log/c2sptlog/managed_confirmation.go:64-70,105-124`,
   `dnsid-go/log/c2sptlog/scan_source.go:193-216,252-329`).
   - What this is: Confirmation always rebuilds history; with `ScanSource`, that
     fetches all entry bundles and checks the entire checkpoint tree. The
     default polling interval is one second.
   - Problem: An unchanged log repeats the same work for each waiting identity.
     The available `chain_head` locator is ignored. The scan's default
     1,000,000-leaf limit also makes this path fail outright on larger logs.
   - Fix: Try a matching saved receipt/head index first, verify it and its
     authorized history, and use the existing history/bundle source or bounded
     scan for later-head recovery. Reuse authenticated evidence when the
     checkpoint is unchanged; retain deadlines and byte/history budgets.
   - If we skip it: Confirmation cost follows total shared-log size rather than
     the pending operation, and small-fixture interoperability will not expose it.

## Design changes

The shared contract now keeps the common result model and existing log binding,
with two fixed management profiles. It does not add capability negotiation,
caller-defined feature flags, another lifecycle framework, or a new log index.

[05](sdk-design/05-transport-and-registry.md#management-contract-selection)
contains the operation matrix, instance safety, saved recovery target, and
acceptance cases. [11](sdk-design/11-c2sp-tlog-binding.md#proof-backed-submission-confirmation)
separates exact-byte journal observation from keyed replay. Configuration,
rotation, Foundry, and OIDC documents refer to the same selection contract.
The design also requires an explicit `v2` base URL. The Go constructor still
applies the old loopback default before reading API options
(`dnsid-go/registry.go:623-638`); it needs that guard when adopting this contract.

Two earlier design assumptions needed correction: not every registry ID is
immutable, and publication-before-append is not a universal SDK requirement.
The open server switches its served rotation key after log completion; the
current DNSid API also has journal-stage-dependent sequencing. SDK activation
requires both accepted continuity and verified current publication, regardless
of internal order. See `server/registry/rotation.go`, `server/registry/entry_write.go`,
and `dnsid/internal/tlog/advance.go` with `EnforceStages` selected in
`dnsid/internal/api/tlog_handlers.go`.

Full management parity still needs server work: atomic expected-instance checks
for destructive lifecycle calls. Durable creation replay or a recoverable
operation handle would also close the lost assigned-name response gap. Neither
can be safely emulated by the SDK. These remain explicit
[open questions](sdk-design/08-open-questions.md#open-server-lifecycle-instance-protection).

Verdict: fix 1 and 2 before treating the Go branch as the template for all SDKs.

Validation: `git diff --check` passed. Local Markdown link targets and code
fence balance were checked in all nine changed/new documents.

Not checked: No SDK tests, live APIs, public DNS, production PKI, or load tests
were run. No implementation code or coverage trackers were changed.

## Update for server contract 0.3.0

| Repository | Branch | Commit |
|---|---|---|
| server | `main` | `f254d47b739dea481f18ff58bb20e45fe88a1c98` (contract `0.3.0`) |
| dnsid | `main` | `2145acd9245e2fa8083af91b4116400e96e325d8` |

Server #233 moved the `v2` prepare routes to `prepare/issuance` and
`prepare/key-rotation` and removed the record, signature and reject routes.
It also changed revoke to the four specification reason codes, removed
`error_code` and the `Idempotency-Key` parameter, limited submission states to
`submitting` and `accepted`, and made unknown `/v2` routes answer 404
`not_found`. The `v1` routes on `dnsid` main are unchanged, so the two APIs now
have different prepare paths.

`scripts/test-server.sh` from dnsid-go `d7241ff` fails against `f254d47` with
`404 [not_found]: no route at /v2/agent/…/tlog/issuance/prepare`. The TypeScript
and Python branches use the same paths. The shared suite still passes because its
fake registries route prepare requests by suffix.

Design changes in this update:

- [05](sdk-design/05-transport-and-registry.md#operation-routes): a route table
  for each API, the `v2` wire rules, and no `Idempotency-Key` on `v2`.
- [05](sdk-design/05-transport-and-registry.md#v2-contract-version): a
  fail-closed check of `info.version` from `/openapi.json` before the first `/v2`
  request, so route drift fails as `UnsupportedRegistry` instead of looking
  like a missing agent.
- [05](sdk-design/05-transport-and-registry.md#v2-submission-outcomes): one
  outcome table for issuance and rotation. Response-validation failures and
  `wrong_state` are unknown outcomes, not rejections. A `200 accepted` receipt
  is a locator for proof, not acceptance.
- [05](sdk-design/05-transport-and-registry.md#managed-lifecycle-operation-contract):
  records without a saved target are `v1`; the URL comes from explicit recovery
  input or an enclosing validated document, never from current settings.
- One `UnsupportedRegistry` type across modules, including Foundry.
- [11](sdk-design/11-c2sp-tlog-binding.md#proof-backed-submission-confirmation):
  the confirmation reader must be bound to the saved `lr`; an unusable
  `chain_head` is ignored; proof observation on `v1` must locate entries without
  `chain_head` or be refused; reused evidence is verified, bounded and scoped to
  confirmation.
- The `v2` record read is unsupported, and the open questions now state the
  required stream condition and the contract-versioning question.

Not changed: the conformance vectors and harness. They do not yet assert these
rules; see the [coverage limits](sdk-design/conformance/README.md#coverage-limits).
