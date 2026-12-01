"""Execute management scripts through native SDK APIs, never fixture verdicts."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from registry_vectors import CAPABILITY, ROOT


def run_registry(sdk: str, requests: list[dict]) -> list[dict]:
    try:
        return _run_registry(sdk, requests)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return [_adapter_error(str(exc)) for _ in requests]


def _run_registry(sdk: str, requests: list[dict]) -> list[dict]:
    if sdk == "py":
        return [_python(request) for request in requests]
    if sdk == "ts":
        env = {**os.environ, "DNSID_TS_DIR": os.environ.get("DNSID_TS_DIR", str(Path.home() / "dnsid-ts"))}
        return _process(["node", str(ROOT / "shims/ts/registry.mjs")], requests, env=env)
    sdk_dir = Path(os.environ.get("DNSID_GO_DIR", Path.home() / "dnsid-go")).resolve()
    # A checkout without the dual-API surface is missing coverage, not a rejection.
    if not (sdk_dir / "registry_api.go").exists():
        return [_missing("dual registry APIs are unavailable") for _ in requests]
    with tempfile.TemporaryDirectory(prefix="dnsid-registry-go-") as directory:
        work = Path(directory)
        input_path, output_path = work / "input.json", work / "output.json"
        input_path.write_text(json.dumps(requests))
        overlay = work / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(sdk_dir / "log/c2sptlog/compliance_registry_test.go"): str(ROOT / "shims/go/testdata/registry_adapter_test.go"),
        }}))
        result = subprocess.run(
            ["go", "test", f"-overlay={overlay}", "./log/c2sptlog", "-run", "^TestComplianceRegistryAdapter$", "-count=1"],
            cwd=sdk_dir, capture_output=True, text=True, timeout=180,
            env={**os.environ, "DNSID_REGISTRY_INPUT": str(input_path), "DNSID_REGISTRY_OUTPUT": str(output_path)},
        )
        if result.returncode or not output_path.exists():
            return [_adapter_error((result.stdout + result.stderr).strip()) for _ in requests]
        return _results(output_path.read_text(), len(requests))


def _process(command, requests, **kwargs):
    result = subprocess.run(command, input=json.dumps(requests), capture_output=True, text=True, timeout=180, **kwargs)
    if result.returncode:
        return [_adapter_error(result.stderr.strip()) for _ in requests]
    return _results(result.stdout, len(requests))


def _results(raw, count):
    values = json.loads(raw)
    if not isinstance(values, list) or len(values) != count or any(not isinstance(value, dict) for value in values):
        raise ValueError("registry adapter returned malformed results")
    return values


def _missing(message):
    return {"ok": False, "error": "CapabilityMissing", "capability": CAPABILITY, "message": message}


def _adapter_error(message):
    return {"ok": False, "error": "AdapterError", "message": message}


def _native_message(exc):
    messages = []
    for _ in range(8):
        messages.append(f"{type(exc).__name__}: {exc}")
        exc = exc.__cause__
        if exc is None:
            break
    return " <- ".join(messages)


def _decode(value):
    return base64.urlsafe_b64decode(value + "==")


def _python(request):
    try:
        from dnsid.models import RegistryConfig
        from dnsid.registry_client import RegistryClient
        if "api" not in RegistryConfig.__dataclass_fields__:
            return _missing("dual registry APIs are unavailable")
        return _PythonRegistry(request, RegistryClient).run()
    except ModuleNotFoundError as exc:
        if exc.name == "dnsid.c2sp_tlog.managed_issuance":
            return _missing(str(exc))
        return _adapter_error(f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # Unexpected errors never satisfy a negative case.
        return _adapter_error(f"{type(exc).__name__}: {exc}")


class _PythonRegistry:
    def __init__(self, request, client_type):
        import httpx
        from dnsid.c2sp_tlog import C2spTlogError
        from dnsid.exceptions import DNSidError

        self.case, self.fixtures = request["registryCase"], request["registryFixtures"]
        self.client_type, self.httpx = client_type, httpx
        self.native_errors = (DNSidError, C2spTlogError)
        self.requests, self.bodies, self.saved_entries, self.submission_keys = [], [], [], []
        self.preparations = self.submissions = self.history_loads = 0
        self.last_error = "none"
        self.native_messages = []
        self.saved = None
        self.blocked = self.case.get("workflow") != "rotation"
        self.step = {}
        self.store = self
        self.all_posts_match = True
        self.activation_durable_before_unblock = True

    def _client(self, config):
        client = self.client_type(config.get("registryUrl"), api=config.get("api", ""), api_key="disposable-registry-token")
        return client

    def _http(self, request):
        self.requests.append(f"{request.method} {request.url.path}")
        path = request.url.path
        if self.case["kind"] == "client":
            reply = self.case.get("detailReply", self.case.get("reply", {"status": 404})) if request.method == "GET" and self.case.get("operation") == "register" else self.case.get("reply", {"status": 404})
        elif path.endswith("/prepare"):
            self.preparations += 1
            field = "partialIssuance" if self.case["workflow"] == "issuance" else "partialRotation"
            return self.httpx.Response(200, content=_decode(self.fixtures[field]), headers={"content-type": "application/json"})
        elif path.endswith("/events"):
            self.submissions += 1
            self.submission_keys.append(request.headers.get("idempotency-key", ""))
            self.bodies.append(bytes(request.content))
            saved = self.saved.entry_bytes if self.saved else b""
            self.all_posts_match &= saved == request.content and self.blocked
            response = self.step.get("submissionResponse", self.case.get("submissionResponse", "ack"))
            if response == "lost":
                raise self.httpx.ReadError("fixture lost response", request=request)
            if response == "wrong_state":
                return self.httpx.Response(409, json={"error": "wrong_state", "code": "wrong_state"})
            body = {"state": "submitting", "entry_hash": hashlib.sha256(request.content).hexdigest()}
            if response == "accepted":
                index = 1 if self.case["workflow"] == "rotation" else 0
                body.update(state="accepted", index=index, lr="{}@{}".format(self.fixtures["lr"], index), key_id=self.fixtures["keys"][index + 1]["kid"])
            return self.httpx.Response(200 if response == "accepted" else 202, json=body)
        else:
            detail = copy.deepcopy(self.fixtures["detail"])
            if self.step.get("replacement"):
                detail["publication_config"]["log_ref"] = self.fixtures["lr"].split("#")[0] + "#IiIiIiIiIiIiIiIiIiIiIg"
            reply = {"status": self.step.get("managementStatus", 200), "body": detail}
        if reply.get("transportError"):
            raise self.httpx.ReadError("fixture lost response", request=request)
        return self.httpx.Response(reply.get("status", 404), json=reply.get("body", {"error": "fixture_error", "code": "fixture_error"}), headers=reply.get("headers"))

    def run(self):
        from dnsid.c2sp_tlog import C2spTlogReader
        real_client = self.httpx.Client
        def transport_client(*args, **kwargs):
            # Retain the native client flags; replace only socket I/O.
            transport = kwargs.pop("transport", None)
            if transport is not None:
                transport.close()
            return real_client(*args, transport=self.httpx.MockTransport(self._http), **kwargs)
        with (
            patch.object(C2spTlogReader, "_now_ms", return_value=self.fixtures["nowMs"]),
            patch.object(self.httpx, "Client", side_effect=transport_client),
        ):
            if self.case["kind"] == "client":
                return self._basic()
            if not callable(getattr(C2spTlogReader, "confirm_submission", None)):
                return _missing("proof-backed submission confirmation is unavailable")
            if self.case["kind"] == "confirmation":
                return self._confirmation()
            return self._workflow()

    def _basic(self):
        from dnsid._crypto import jwk_from_dict
        from dnsid.models import AgentRegistrationInput

        out = {"ok": True}
        try:
            with self._client(self.case["config"]) as client:
                op, domain = self.case["operation"], self.fixtures["domain"]
                if op == "detail":
                    client.get_registration(domain)
                elif op == "register":
                    values = {"managed": True, "name": "agent", "public_key_jwk": jwk_from_dict(self.fixtures["keys"][1]["public"])}
                    fields = {"zoneId": "zone_id", "governanceDomain": "governance_domain", "rootDomain": "root_domain"}
                    values.update({fields.get(key, key): value for key, value in self.case.get("registrationInput", {}).items()})
                    client.register_agent(AgentRegistrationInput(**values), self.case.get("idempotencyKey"))
                elif op == "live":
                    from dnsid.models import LiveAgentRegistrationInput
                    client.register_live_agent(LiveAgentRegistrationInput(name="agent", public_key_jwk=jwk_from_dict(self.fixtures["keys"][1]["public"])), "fixture-create")
                elif op == "onboarding":
                    client.get_organization_onboarding()
                elif op == "revoke":
                    from dnsid.enums import RegistryRevocationReason
                    client.revoke_agent(domain, domain, RegistryRevocationReason.OWNER_REQUEST)
                elif op == "retire":
                    client.retire_agent(domain, domain)
                elif op == "cancel":
                    client.cancel_agent(domain)
                elif op == "unregister":
                    client.unregister_agent(domain)
                elif op == "publish_signature":
                    client.publish_signature(domain, "AA")
                else:
                    raise ValueError(f"unknown registry operation {op}")
        except self.native_errors as exc:
            self.last_error = "native"
            out["message"] = _native_message(exc)
            out["creationKnown"] = bool(getattr(exc, "registration_response", None))
            out["creationTarget"] = {"registryUrl": getattr(exc, "registration_registry_url", ""), "api": getattr(exc, "registration_registry_api", "")}
        return {**out, "requests": self.requests, "lastError": self.last_error}

    def _evidence(self):
        name = self.step.get("evidence", self.case.get("evidence", "pending"))
        if name == "invalid_checkpoint":
            return self.fixtures["evidence"]["invalid"]
        if name == "same_id_different_bytes":
            return self.fixtures["evidence"]["alternate"]
        if name in {"included", "wrong_stream"}:
            key = "rotation" if self.case.get("workflow") == "rotation" else "genesis"
        elif name == "later_head":
            key = "later" if self.case.get("workflow") == "rotation" else "rotation"
        else:
            key = "genesis" if self.case.get("workflow") == "rotation" else "empty"
        return self.fixtures["evidence"][key]

    def _reader(self, lr=None, evidence=None):
        from dnsid._crypto import jwk_from_dict
        from dnsid.c2sp_tlog import (
            C2spResourceFetchGuarantees, C2spTlogReader, C2spTlogReaderOptions,
            IndexedEntry, StreamEvidence, parse_checkpoint, parse_c2sp_policy_file,
        )
        adapter = self
        class Source:
            def security_guarantees(self):
                return C2spResourceFetchGuarantees(True, True, True, True, True)

            def fetch_checkpoint(self, _reference):
                return (evidence or adapter._evidence())["checkpoint"].encode()

            def load_stream(self, _reference, _domain):
                adapter.history_loads += 1
                raw = evidence or adapter._evidence()
                return StreamEvidence(checkpoint=parse_checkpoint(raw["checkpoint"]), complete=True,
                    entries=[IndexedEntry(index=item["index"], data=_decode(item["entry"])) for item in raw["entries"]])

        raw = evidence or self._evidence()
        return C2spTlogReader(lr or self.fixtures["lr"], C2spTlogReaderOptions(
            policy=parse_c2sp_policy_file(raw["policy"]), source=Source(),
            entity_key=jwk_from_dict(raw["entityJwk"]), checkpoint_freshness_ms=60_000,
        ))

    def _confirmation(self):
        entry = self.fixtures["es256Original"] if self.case["evidence"] == "same_id_different_bytes" else self.fixtures["issuance"]
        lr = self.fixtures["lr"]
        if self.case["evidence"] == "wrong_stream":
            lr = lr.split("#")[0] + "#IiIiIiIiIiIiIiIiIiIiIg"
        reader = self._reader(lr)
        confirmed, repeated = False, 0
        for i in range(self.case.get("repeats", 1)):
            before = self.history_loads
            try:
                confirmed = reader.confirm_submission(self.fixtures["domain"], _decode(entry)) is not None
            except self.native_errors:
                self.last_error = "native"
            if i:
                repeated += self.history_loads - before
        return {"ok": True, "confirmed": confirmed, "lastError": self.last_error, "repeatedHistoryLoads": repeated}

    def create_managed_issuance(self, initial):
        if self.saved is not None:
            return copy.deepcopy(self.saved)
        self.persist_managed_issuance(initial)
        return None

    def load_managed_issuance(self, _domain):
        return copy.deepcopy(self.saved)

    def persist_managed_issuance(self, state):
        self.saved = copy.deepcopy(state)
        if state.entry_bytes:
            self.saved_entries.append(bytes(state.entry_bytes))

    def _workflow(self):
        from dnsid._crypto import jwk_from_dict
        from dnsid.c2sp_tlog.managed_issuance import begin_managed_issuance, resume_managed_issuance

        self.provider = _Provider(self.fixtures["keys"][1:])
        self.entity = _Provider(self.fixtures["keys"][:1])
        snapshots, resume_requests = [], []
        signed_after_begin = 0
        for self.step in self.case["steps"]:
            # Each workflow stage reopens dependencies, as after process restart.
            reader = self._reader()
            manager = self._manager(reader, self.step.get("logReference")) if self.case["workflow"] == "rotation" else None
            self.last_error = "none"
            config = {**self.case["config"], **{key: self.step[key] for key in ("registryUrl", "api") if key in self.step}}
            before = len(self.requests)
            try:
                with self._client(config) as concrete:
                    client = _RegistryWrapper(concrete, self.case.get("missingTarget", False)) if self.case.get("wrapped") else concrete
                    lr = self.step.get("logReference", self.fixtures["lr"])
                    confirmation = reader if self.step.get("confirmation", True) else None
                    if self.case["workflow"] == "issuance":
                        options = dict(domain=self.fixtures["domain"], log_reference=lr,
                            entity_public_key=jwk_from_dict(self.fixtures["keys"][0]["public"]),
                            key_provider=self.provider, registry_client=client, store=self,
                            set_activation_blocked=self._block, confirmation_reader=confirmation)
                        if self.step["action"] == "begin":
                            begin_managed_issuance(**options, governance_id=self.fixtures["governanceId"], idempotency_key="fixture-operation")
                        else:
                            resume_managed_issuance(**options)
                    else:
                        hooks = dict(persist_rotation=self.persist_managed_issuance,
                            set_application_signing_paused=self._block, confirmation_reader=confirmation)
                        if self.step["action"] == "begin":
                            manager.rotate_operational_key(client, idempotency_key="fixture-operation", **hooks)
                        else:
                            manager.resume_key_rotation(client, self.saved, **hooks)
            except self.native_errors as exc:
                self.last_error = "native"
                self.native_messages.append(_native_message(exc))
            if self.step["action"] == "begin":
                signed_after_begin = self.provider.sign_calls
            else:
                resume_requests.append(len(self.requests) - before)
            submission = getattr(self.saved, "submission", None)
            activated = bool(getattr(self.saved, "activated", False))
            snapshots.append({"persisted": self.saved is not None, "accepted": bool(submission and submission.state == "accepted"), "activated": activated, "blocked": self.blocked})
        return {"ok": True, "snapshots": snapshots, "lastError": self.last_error,
            "preparations": self.preparations, "submissions": self.submissions,
            "keyGenerations": self.provider.generations, "resumeRequests": resume_requests,
            "submissionKeys": self.submission_keys,
            "nativeErrors": self.native_messages,
            "signedAgain": self.provider.sign_calls != signed_after_begin,
            "entryStable": len(set(self.saved_entries)) <= 1,
            "allPostsMatchSaved": self.all_posts_match and len(set(self.bodies)) <= 1,
            "activationDurableBeforeUnblock": self.activation_durable_before_unblock}

    def _block(self, value):
        if not value and self.case["workflow"] == "rotation":
            self.activation_durable_before_unblock &= bool(self.saved and self.saved.activated and self.saved.submission.state == "accepted")
        self.blocked = value

    def _manager(self, reader, lr=None):
        from datetime import datetime, UTC
        from dnsid import DnsidConfig, IdentityConfig, IdentityManager, IdentityManagerDependencies, LogRegistry, TXTRecord, DNSSECState
        from dnsid.models import TLSCertificate
        adapter = self
        config = DnsidConfig(identity=IdentityConfig(domain=self.fixtures["domain"], governance_id=self.fixtures["governanceId"],
            log_ref=lr or self.fixtures["lr"], ek_url="https://example.test/ek", ku_url="https://agent.example/ku", status_url="https://agent.example/su"))
        logs = LogRegistry()
        logs.register("c2sp-tlog", lambda _lr: reader)
        class Resolver:
            def fetch_txt(self, name):
                if name != "_dnsid.agent.example":
                    raise ValueError(f"unexpected fixture DNS request {name}")
                return [TXTRecord(strings=[manager.create_txt_record().encode()], ttl=60)], DNSSECState.UNKNOWN
        class Fetcher:
            def fetch_strict_json(self, url, *args, **kwargs):
                if url == "https://example.test/ek":
                    return {"keys": [adapter.fixtures["keys"][0]["public"]]}, TLSCertificate(not_after=datetime(2099, 1, 1, tzinfo=UTC), san_dns_names=["example.test"])
                if url == "https://agent.example/ku":
                    key = 2 if adapter.step.get("publication") == "new" else 1
                    return {"keys": [adapter.fixtures["keys"][key]["public"]]}, TLSCertificate(not_after=datetime(2099, 1, 1, tzinfo=UTC), san_dns_names=["agent.example"])
                if url == "https://agent.example/su":
                    return {"state": "ACTIVE", "lastTransitionAt": "2026-06-23T00:00:00Z"}, TLSCertificate(not_after=datetime(2099, 1, 1, tzinfo=UTC), san_dns_names=["agent.example"])
                raise ValueError(f"unexpected fixture public request {url}")
        manager = IdentityManager(config, self.provider, IdentityManagerDependencies(
            entity_key_provider=self.entity, dns_resolver=Resolver(), https_fetcher=Fetcher(), log_registry=logs))
        return manager


class _RegistryWrapper:
    """Expose workflow methods only, as an application logging wrapper would."""
    def __init__(self, client, missing_target):
        self.client, self.missing_target = client, missing_target

    @property
    def registry_config(self):
        return None if self.missing_target else self.client.registry_config

    def prepare_issuance(self, *args):
        return self.client.prepare_issuance(*args)

    def prepare_key_rotation(self, *args):
        return self.client.prepare_key_rotation(*args)

    def submit_prepared_event(self, *args):
        return self.client.submit_prepared_event(*args)


class _Provider:
    def __init__(self, fixtures):
        from dnsid._crypto import jwk_from_dict
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.keys = {item["kid"]: (jwk_from_dict(item["public"]), Ed25519PrivateKey.from_private_bytes(_decode(item["seed"]))) for item in fixtures}
        self.active = fixtures[0]["kid"]
        self.next = fixtures[-1]["kid"]
        self.retired = set()
        self.generations = self.sign_calls = 0

    def signing_key(self):
        return self.keys[self.active][0]

    def jwk(self, kid=None):
        return self.keys[kid or self.active][0]

    def list_key_ids(self):
        return [kid for kid in self.keys if kid not in self.retired]

    def sign(self, payload):
        return self.sign_key(self.active, payload)

    def sign_key(self, kid, payload):
        self.sign_calls += 1
        return self.keys[kid][1].sign(payload)

    def generation_algorithm(self):
        return "EdDSA"

    def generate_key(self):
        self.generations += 1
        return self.next

    def activate(self, kid):
        self.active = kid

    def supersede(self, kid, *, allow_active=False):
        self.retired.add(kid)
