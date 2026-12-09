"""Run full SDK verification with signed TXT and controlled dependency failures."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def verify_go(requests: list[dict]) -> list[dict]:
    sdk = Path(os.environ.get("DNSID_GO_DIR", Path.home() / "dnsid-go")).resolve()
    with tempfile.TemporaryDirectory(prefix="dnsid-precedence-go-") as directory:
        work = Path(directory)
        source, output = work / "input.json", work / "output.json"
        source.write_text(json.dumps(requests))
        overlay = work / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(sdk / "compliance_precedence_test.go"):
                str(ROOT / "shims/go/testdata/verification_precedence_test.go"),
        }}))
        proc = subprocess.run(
            ["go", "test", f"-overlay={overlay}", ".", "-run",
             "^TestComplianceVerificationPrecedence$", "-count=1", "-timeout=90s"],
            cwd=sdk, capture_output=True, text=True, timeout=100,
            env={**os.environ, "DNSID_PRECEDENCE_INPUT": str(source),
                 "DNSID_PRECEDENCE_OUTPUT": str(output)},
        )
        if proc.returncode or not output.exists():
            return [{"ok": False, "error": "AdapterError", "message": proc.stdout + proc.stderr}
                    for _ in requests]
        return json.loads(output.read_text())


def verify_python(req: dict) -> dict:
    async def run():
        sync = await asyncio.to_thread(_verify_python, req, False)
        native = await _verify_python(req, True)
        # Error messages and native class names are diagnostics, not the contract.
        fields = ("ok", "error", "code", "transient", "agentState", "httpStatus",
                  "statusFetched")
        if req.get("stop"):
            fields += ("invocationEnded", "callerCancelled", "identityDelivered", "withinBudget")
        native["syncMatchesAsync"] = all(sync.get(k) == native.get(k) for k in fields)
        native["syncCachedActive"] = sync.get("cachedActive")
        native["syncResult"] = sync
        return native

    try:
        return asyncio.run(run())
    except Exception as exc:  # Unexpected SDK/adapter failures must not count as rejection.
        return {"ok": False, "error": "AdapterError", "message": f"{type(exc).__name__}: {exc}"}


def _verify_python(req: dict, asynchronous: bool):
    import base64

    from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from dnsid import (DNSResolver, DNSSECState, DnsidConfig, HTTPSFetcher,
                       IdentityManager, IdentityManagerDependencies, LogRegistry,
                       VerificationConfig, VerificationError, remaining_seconds,
                       verification_budget)
    from dnsid.enums import VerificationCode as Code
    from dnsid.interfaces import IdentityCache, NoopLogReader
    from dnsid.models import DnsIdTxtRecord, TLSCertificate, TXTRecord

    def b64(raw):
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def key(kid):
        private = generate_private_key(SECP256R1())
        numbers = private.public_key().public_numbers()
        return private, {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                         "kid": kid, "x": b64(numbers.x.to_bytes(32, "big")),
                         "y": b64(numbers.y.to_bytes(32, "big"))}

    domain = "agent.example.com"
    private, entity = key("entity")
    _, operational = key("operational")
    record = DnsIdTxtRecord(v="dnsid-draft-01", identity_fqdn=domain, gi=domain,
                           ek=f"https://{domain}/ek", ku=f"https://{domain}/ku",
                           su=f"https://{domain}/status", lr="testlog:precedence", ka="24h")
    r, s = decode_dss_signature(private.sign(record.canonical().encode(), ECDSA(hashes.SHA256())))
    record.sg = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    cert = TLSCertificate(not_after=datetime.now(timezone.utc) + timedelta(days=1),
                          san_dns_names=[domain])
    delivered = {branch: threading.Event() for branch in ("identity", "status")}
    status_started, cancelled, cleanup = threading.Event(), threading.Event(), threading.Event()
    testing = False
    invoked_at = 0.0
    timeout = 0.5 if req.get("stop") == "deadline" else 2.5
    cancelled_at = None
    status_fetched = False
    start_older = False
    older_started, older_release = threading.Event(), threading.Event()

    def wait(event):
        while not event.wait(0.002):
            if cleanup.is_set():
                raise RuntimeError("adapter cleanup interrupted dependency")
            remaining_seconds()

    def gate(branch):
        if testing and branch != req["first"]:
            wait(delivered[req["first"]])

    def failure(code, *, transient=False, http=None):
        return VerificationError(code, f"injected {req['identity']}", transient=transient,
                                 http_status=http)

    class Cache(IdentityCache):
        def __init__(self):
            self.entries, self.lock = {}, threading.Lock()

        def get(self, name):
            with self.lock:
                result = self.entries.get(name)
                if result and datetime.now(timezone.utc) < result.expiry():
                    return result
                self.entries.pop(name, None)
                return None

        def put(self, name, result):
            with self.lock:
                self.entries[name] = result

        def evict(self, name):
            with self.lock:
                self.entries.pop(name, None)

    class Resolver(DNSResolver):
        def fetch_txt(self, name):
            assert name == f"_dnsid.{domain}"
            return [TXTRecord([record.serialize().encode()], ttl=300)], DNSSECState.UNSIGNED

        async def async_fetch_txt(self, name):
            return self.fetch_txt(name)

    class Reader(NoopLogReader):
        def verify_bilateral_binding(self, *_args):
            if testing and req["identity"].startswith("log-"):
                gate("identity")
                delivered["identity"].set()
                raise failure(Code.LOG_ERROR, transient=req["identity"] == "log-unavailable")
            return SimpleNamespace(initial_operational_thumbprint="initial")

        def verify_operational_continuity(self, *_args):
            pass

        def key_timestamp(self, *_args):
            if testing and req["identity"] == "key-age":
                gate("identity")
                delivered["identity"].set()
                return datetime.now(timezone.utc) - timedelta(days=2)
            return datetime.now(timezone.utc)

    class Fetcher(HTTPSFetcher):
        def fetch_strict_json(self, url, **_kwargs):
            nonlocal status_fetched
            if url == record.ek:
                if testing and req["identity"] == "ek-http-410":
                    raise failure(Code.HTTP_ERROR, http=410)
                return {"keys": [entity]}, cert
            if url == record.su:
                if start_older and not testing:
                    older_started.set()
                    wait(older_release)
                    return {"state": "ACTIVE", "lastTransitionAt": datetime.now(timezone.utc).isoformat()}, cert
                if testing:
                    status_fetched = True
                    status_started.set()
                    gate("status")
                    if req["status"] == "blocked":
                        wait(cleanup)
                        remaining_seconds()
                    delivered["status"].set()
                    if req["status"] == "unavailable":
                        raise failure(Code.STATUS_UNAVAILABLE, transient=True)
                state = req["status"] if testing else "ACTIVE"
                data = {"state": state, "lastTransitionAt": datetime.now(timezone.utc).isoformat()}
                if state == "REVOKED":
                    data["revocationReason"] = "keyCompromise"
                if state == "malformed":
                    del data["lastTransitionAt"]
                if state == "stale":
                    data["lastTransitionAt"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
                return data, cert
            assert url == record.ku, url
            if testing and not req["identity"].startswith("log-") and req["identity"] != "key-age":
                gate("identity")
                delivered["identity"].set()
                if req["identity"].startswith("http-"):
                    status = int(req["identity"][5:])
                    raise failure(Code.HTTP_ERROR, transient=status >= 500, http=status)
                for name, code, transient in (("timeout", Code.JWKS_UNAVAILABLE, True),
                                               ("tls", Code.TLS_ERROR, False),
                                               ("policy", Code.FETCH_POLICY_DENIED, False)):
                    if req["identity"] == name:
                        raise failure(code, transient=transient)
            return {"keys": [] if testing and req["identity"] == "invalid-keys" else [operational]}, cert

        async def async_fetch_strict_json(self, url, **kwargs):
            return await asyncio.to_thread(self.fetch_strict_json, url, **kwargs)

    registry = LogRegistry()
    registry.register("testlog", lambda _: Reader("testlog"))
    cache = Cache()
    manager = IdentityManager(
        DnsidConfig(verification=VerificationConfig(
            status_check_interval=timedelta(0) if req.get("olderWorker") else timedelta(minutes=5))),
        deps=IdentityManagerDependencies(dns_resolver=Resolver(), https_fetcher=Fetcher(),
                                         log_registry=registry, cache=cache),
    )

    def start(on_cancel=None):
        nonlocal testing, invoked_at
        invoked_at = time.monotonic()
        testing = True
        if req["identity"] == "signature":
            raw = bytearray(base64.urlsafe_b64decode(record.sg + "=="))
            raw[0] ^= 1
            record.sg = b64(raw)
        if req.get("stop") == "cancel":
            def cancel():
                nonlocal cancelled_at
                for event in (delivered["identity"], status_started):
                    while not event.wait(0.002):
                        if cleanup.is_set():
                            return
                cancelled_at = time.monotonic()
                cancelled.set()
                if on_cancel:
                    on_cancel()
            thread = threading.Thread(target=cancel, daemon=True)
            thread.start()
            return thread
        return None

    def result(exc=None):
        value = {"ok": exc is None, "statusFetched": status_fetched,
                 "cachedActive": any(cache.get(key) is not None for key in list(cache.entries))}
        if exc is not None:
            if isinstance(exc, asyncio.CancelledError):
                value.update(error="VerificationError", code="Cancelled", transient=True,
                             agentState=None, httpStatus=None, nativeError="CancelledError")
            elif isinstance(exc, VerificationError):
                codes = {"HTTP_ERROR": "HTTPError", "JWKS_UNAVAILABLE": "JWKSUnavailable",
                         "STATUS_UNAVAILABLE": "StatusUnavailable", "TLS_ERROR": "TLSError"}
                code = codes.get(exc.code.name, "".join(part.title() for part in exc.code.name.split("_")))
                if exc.code == Code.DEADLINE_EXCEEDED and cancelled.is_set():
                    code = "Cancelled"
                value.update(error="VerificationError", code=code, transient=exc.transient,
                             agentState=exc.agent_state, httpStatus=exc.http_status,
                             nativeError=exc.code.name)
            else:
                return {"ok": False, "error": "AdapterError", "message": f"{type(exc).__name__}: {exc}"}
            value.update(identityDelivered=delivered["identity"].is_set(),
                         callerCancelled=cancelled.is_set(),
                         invocationEnded=cancelled.is_set() or time.monotonic() - invoked_at >= timeout,
                         withinBudget=time.monotonic() - (cancelled_at or invoked_at) <=
                         (0.25 if cancelled_at else timeout + 0.25))
        return value

    def finish(thread):
        older_release.set()
        cleanup.set()
        if thread:
            thread.join(1)

    async def native():
        nonlocal start_older
        thread, older_worker = None, None
        try:
            async with manager:
                if req["operation"] == "refresh":
                    await manager.async_verify_domain(domain)
                if req.get("olderWorker"):
                    start_older = True
                    older_worker = asyncio.create_task(manager.async_verify_domain(domain))
                    if not await asyncio.to_thread(older_started.wait, 2):
                        raise RuntimeError("older worker did not fetch status")
                loop, task = asyncio.get_running_loop(), asyncio.current_task()
                thread = start(lambda: loop.call_soon_threadsafe(task.cancel))
                error = None
                try:
                    with verification_budget(timeout=timeout, cancelled=cancelled):
                        if req["operation"] == "refresh":
                            await manager.async_refresh_domain(domain)
                        else:
                            await manager.async_verify_domain(domain)
                except (Exception, asyncio.CancelledError) as exc:
                    error = exc
                finally:
                    finish(thread)
                    if older_worker:
                        outcomes = await asyncio.gather(older_worker, return_exceptions=True)
                        for outcome in outcomes:
                            if isinstance(outcome, BaseException) and not isinstance(outcome, VerificationError):
                                raise outcome
                return result(error)
        finally:
            finish(thread)

    if asynchronous:
        return native()
    from concurrent.futures import ThreadPoolExecutor

    thread = None
    try:
        with manager, ThreadPoolExecutor(max_workers=1) as pool:
            if req["operation"] == "refresh":
                manager.verify_domain(domain)
            older_worker = None
            if req.get("olderWorker"):
                start_older = True
                older_worker = pool.submit(manager.verify_domain, domain)
                if not older_started.wait(2):
                    raise RuntimeError("older worker did not fetch status")
            thread = start()
            error = None
            try:
                with verification_budget(timeout=timeout, cancelled=cancelled):
                    if req["operation"] == "refresh":
                        manager.refresh_domain(domain)
                    else:
                        manager.verify_domain(domain)
            except Exception as exc:
                error = exc
            finally:
                finish(thread)
                if older_worker:
                    try:
                        older_worker.result(timeout=3)
                    except VerificationError:
                        pass  # An older worker may be rejected; only cache resurrection is tested.
            return result(error)
    finally:
        finish(thread)
