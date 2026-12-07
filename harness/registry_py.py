"""dnsid-py registry interop shim: runs harness/registry_interop.py's ordered
operations against one live registry and reports observed facts."""

from __future__ import annotations

import copy
import json
import sys
import time
from dataclasses import replace
from types import SimpleNamespace

from dnsid import (
    JWK,
    AgentRegistrationInput,
    DnsidConfig,
    IdentityConfig,
    IdentityManager,
    IdentityManagerDependencies,
    ListAgentsOptions,
    LocalKeyProvider,
    RegistryClient,
    RegistryRevocationReason,
)
from dnsid.c2sp_tlog import (
    C2spTlogReader,
    C2spTlogReaderOptions,
    C2spTlogVerificationOptions,
    begin_managed_issuance,
    complete_managed_issuance,
    create_c2sp_tlog_verification_registry,
    resume_managed_issuance,
)
from dnsid.c2sp_tlog.policy import parse_c2sp_policy_file
from dnsid.c2sp_tlog.resource_fetcher import SafeC2spResourceFetcher
from dnsid.enums import VerificationCode
from dnsid.exceptions import VerificationError
from dnsid.jose import JoseProfile
from dnsid.models import TransportConfig

env = SimpleNamespace()
agents: dict[str, SimpleNamespace] = {}


def until(action, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        value = action()
        if value:
            return value
        if time.monotonic() > deadline:
            raise TimeoutError("timed out waiting for the registry")
        time.sleep(0.5)


def agent(name):
    found = agents.get(name)
    if found is None or found.registration is None:
        raise LookupError(f"no registration for {name}")
    return found


class Store:
    """In-memory exclusive issuance store."""

    def __init__(self):
        self.state = None

    def create_managed_issuance(self, state):
        if self.state is not None:
            return copy.deepcopy(self.state)
        self.state = copy.deepcopy(state)
        return None

    def persist_managed_issuance(self, state):
        self.state = copy.deepcopy(state)

    def load_managed_issuance(self, domain):
        return copy.deepcopy(self.state)


def registry_open(req):
    env.transport = TransportConfig(
        dns_server=req["dnsServer"], ca_bundle_path=req["caBundle"],
        private_address_hosts=frozenset(req["privateAddressHosts"]),
    )
    env.url, env.api, env.effective_api = req["registryUrl"], req["api"], req["effectiveApi"]
    env.token = req["token"]
    env.registry = RegistryClient(env.url, api_key=env.token, **({"api": req["api"]} if req["api"] else {}))
    env.logs = create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
        policy_document=req["policy"].encode(), transport_config=env.transport,
        checkpoint_freshness_ms=60_000, max_clock_skew_ms=2_000,
    ))
    env.fetcher = SafeC2spResourceFetcher(transport_config=env.transport)
    env.policy = parse_c2sp_policy_file(req["policy"])
    return {}


def registry_register(req):
    a = agents.setdefault(req["name"], SimpleNamespace(domain=req["domain"], provider=LocalKeyProvider.generate(), registration=None))
    r = env.registry.register_agent(
        AgentRegistrationInput(domain=a.domain, name=f"registry interop {req['name']}", public_key_jwk=a.provider.signing_key()),
        req.get("idempotencyKey"),
    )
    a.registration = r
    log_ref = r.publication_config.log_ref if r.publication_config else ""
    return {"id": r.id, "domain": r.domain, "registryApi": r.registry_api, "registryUrl": r.registry_url,
            "logRefBound": log_ref.endswith("#" + r.id)}


def registry_status(req):
    domain = agents[req["name"]].domain
    if req.get("until"):
        r = until(lambda: (s := env.registry.get_registration(domain)) and s.registry_status == req["until"] and s)
    else:
        r = env.registry.get_registration(domain)
    return {"found": True, "id": r.id, "status": r.registry_status} if r else {"found": False}


def _issuance_args(a):
    pub = a.registration.publication_config
    return dict(domain=a.registration.domain, log_reference=pub.log_ref, entity_public_key=a.entity_key,
                key_provider=a.provider, registry_client=env.registry, store=a.store,
                set_activation_blocked=lambda value: None, log_registry=env.logs)


def registry_issue(req):
    a = agent(req["name"])
    pub = a.registration.publication_config
    a.entity_key = JWK.from_dict(json.loads(env.fetcher.fetch_bounded(pub.ek_url, 65536))["keys"][0])
    a.manager = IdentityManager(
        DnsidConfig(identity=IdentityConfig(
            domain=a.registration.domain, governance_id=pub.governance_id, log_ref=pub.log_ref,
            status_url=pub.status_url, ek_url=pub.ek_url, ku_url=pub.ku_url,
        ), transport=env.transport),
        a.provider, deps=IdentityManagerDependencies(log_registry=env.logs),
    )
    a.store = Store()
    threw = False
    try:
        begin_managed_issuance(**_issuance_args(a), governance_id=pub.governance_id, idempotency_key=f"issue-{req['name']}")
    except Exception:
        if a.store.state is None:
            raise
        threw = True
    state = a.store.state
    a.issuance_bytes = state.entry_bytes
    return {"threw": threw, "submission": state.submission.state if state.submission else None, "activated": state.complete}


def registry_resume_issuance(req):
    a = agent(req["name"])
    if req.get("legacy"):
        a.store.state = replace(a.store.state, registry_url="", registry_api="")
    state = until(lambda: (s := resume_managed_issuance(**_issuance_args(a))).submission.accepted and s)
    return {"accepted": state.submission.accepted, "sameBytes": state.entry_bytes == a.issuance_bytes, "registryApi": state.registry_api}


def registry_publication(req):
    a = agent(req["name"])

    def published():
        # CoreDNS reloads zone files after the registry reports publication.
        try:
            a.manager.await_registry_managed_publication(env.registry, timeout=60, interval=0.5)
            return a.manager.verify_local_publication()
        except VerificationError as exc:
            if exc.code != VerificationCode.RECORD_NOT_FOUND:
                raise
            return None

    verified = until(published)
    if not a.store.state.complete:
        complete_managed_issuance(a.registration.domain, a.store, lambda value: None)
    jose = JoseProfile.from_identity_manager(a.manager)
    payload, _ = jose.verify_jws(jose.create_jws(b"registry interop"))
    return {"status": env.registry.get_registration(a.registration.domain).registry_status,
            "logRefMatches": verified.record.lr == a.registration.publication_config.log_ref,
            "jwsVerified": payload == b"registry interop"}


def _rotation_hooks(a):
    return dict(persist_rotation=lambda state: a.rotations.append(copy.deepcopy(state)),
                set_application_signing_paused=a.paused.append)


def registry_rotate(req):
    a = agent(req["name"])
    a.rotations, a.paused = [], []
    threw = False
    try:
        a.manager.rotate_operational_key(env.registry, idempotency_key=f"rotate-{req['name']}", **_rotation_hooks(a))
    except Exception:
        if not a.rotations:
            raise
        threw = True
    state = a.rotations[-1]
    a.rotation_bytes = state.entry_bytes
    return {"threw": threw, "submission": state.submission.state if state.submission else None, "activated": state.activated,
            "paused": bool(a.paused and a.paused[-1]), "signerUnchanged": a.provider.signing_key().kid == state.previous_kid}


def registry_resume_rotation(req):
    a = agent(req["name"])
    if req.get("legacy"):
        a.rotations.append(replace(a.rotations[-1], registry_url="", registry_api=""))

    def attempt():
        try:
            return (s := a.manager.resume_key_rotation(env.registry, a.rotations[-1], **_rotation_hooks(a))).activated and s
        except Exception as exc:
            if type(exc).__name__ != "ManagedKeyRotationActivationError":
                raise
            return None

    state = until(attempt)
    return {"activated": state.activated, "paused": bool(a.paused and a.paused[-1]),
            "signerIsNew": a.provider.signing_key().kid == state.new_kid,
            "sameBytes": state.entry_bytes == a.rotation_bytes, "registryApi": state.registry_api}


def registry_history(req):
    a = agent(req["name"])
    # A reader keeps one verified snapshot; lifecycle checks need a new one.
    def read():
        reader = C2spTlogReader(a.registration.publication_config.log_ref, C2spTlogReaderOptions(
            policy=env.policy, transport=env.fetcher, entity_key=a.entity_key, checkpoint_freshness_ms=60_000,
        ))
        history = reader.rebuild_history(a.registration.domain)
        return len(history) >= req.get("minEvents", 0) and history

    events = until(read)
    return {"events": [str(getattr(e.event_type, "value", e.event_type)) for e in events]}


def registry_retire(req):
    r = agent(req["name"]).registration
    env.registry.retire_agent(r.domain, r.id)
    return {}


def registry_revoke(req):
    r = agent(req["name"]).registration
    env.registry.revoke_agent(r.domain, r.id, RegistryRevocationReason.KEY_COMPROMISE)
    return {}


def registry_cancel(req):
    r = agent(req["name"]).registration
    env.registry.cancel_agent(r.domain, r.id)
    return {}


def registry_list(req):
    rows, cursors, cursor, repeated, over = [], set(), "", False, False
    while True:
        page = env.registry.list_agents(ListAgentsOptions(limit=req["limit"], cursor=cursor))
        over = over or len(page.agents) > req["limit"]
        rows += [{"id": row.id, "domain": row.domain, "status": row.status} for row in page.agents]
        cursor = page.next_cursor
        if not cursor:
            break
        if cursor in cursors:
            repeated = True
            break
        cursors.add(cursor)
    return {"rows": rows, "overLimit": over, "repeatedCursor": repeated}


def registry_wrong_api(req):
    with RegistryClient(env.url, api_key=env.token, api="v1" if env.effective_api == "v2" else "v2") as wrong:
        wrong.list_agents()
    return {}


def main():
    results = []
    for req in json.load(sys.stdin):
        try:
            if not req["op"].startswith("registry_"):
                raise ValueError(f"unknown op {req['op']}")
            results.append({"ok": True, **globals()[req["op"]](req)})
        except Exception as exc:  # noqa: BLE001 - report every SDK failure as a fact
            results.append({"ok": False, "error": type(exc).__name__, "code": getattr(exc, "error_code", None) or None,
                            "replaced": bool(getattr(exc, "registration_replaced", False)), "message": str(exc)})
    json.dump(results, sys.stdout)


if __name__ == "__main__":
    main()
