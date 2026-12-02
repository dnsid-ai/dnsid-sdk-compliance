#!/usr/bin/env python3
"""Hosted-flow parity suite for Known Foundry ``create()``.

Protocol fixtures (``run.py``) feed bytes to SDK verifiers. This suite instead
runs each SDK's configured ``create(name)`` facade, from environment
configuration to HTTP calls, against a registry emulator. For every scenario
it checks that Go, Python, and TypeScript send the same requests and return
the same outcome. See docs/hosted-flow-tests.md.

The emulator serves the two endpoints ``create()`` uses
(``GET /api/v1/org/onboarding`` and ``POST /api/v1/agent``) under the wire
contract in docs/sdk-design/05 and 13. ``--registry-url`` runs the same SDK
drivers against an external registry such as ``cmd/local-registry serve`` and
reports outcomes without the emulator's request assertions.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ORG = "11111111-1111-4111-8111-111111111111"
GI = "example.com"
API_KEY = "hosted-create-test-key"
NAME = "billing-agent"
DOMAIN = "billing-agent-7f3a.agents.example.com"
AGENT_ID = "agt_hosted_create_1"
NONCE = "nonce-hosted-create-1"
# Fixed Ed25519 key (seed bytes 0..31) so every SDK derives the same registrationKey.
PUBLIC_X = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
PRIVATE_JWK = {"kty": "OKP", "crv": "Ed25519", "x": PUBLIC_X, "d": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}

READY_ONBOARDING = {
    "org_id": ORG,
    "governance_domain": GI,
    "gi": {"domain": GI, "state": "verified", "gate_authorized": True},
    "ek": {"status": "verified"},
}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jcs_strings(values: list[str]) -> bytes:
    # ponytail: RFC 8785 for an array of plain strings only; json.dumps matches it for the names used here.
    return json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()


def thumbprint() -> str:
    return b64url(hashlib.sha256(jcs_members({"crv": "Ed25519", "kty": "OKP", "x": PUBLIC_X})).digest())


def jcs_members(value: dict[str, str]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def registration_key(name: str = NAME, key_id: str = "") -> str:
    material = ["dnsid-managed-registration-v1", ORG, name, key_id or thumbprint()]
    return b64url(hashlib.sha256(jcs_strings(material)).digest())


def challenge_pending(request_id: str) -> dict[str, Any]:
    transcript = {
        "protocol": "dnsid-live-provisioning-pop/v1", "org_id": ORG, "agent_id": AGENT_ID,
        "fqdn": DOMAIN, "key_id": thumbprint(), "nonce": NONCE, "expires_at": "2099-01-01T00:00:00Z",
    }
    return {
        "request_id": request_id, "agent_id": AGENT_ID, "status": "challenge_pending",
        "challenge": NONCE, "challenge_message": b64url(json.dumps(transcript).encode()),
    }


def accepted_without_domain(request_id: str) -> dict[str, Any]:
    return {"request_id": request_id, "agent_id": AGENT_ID, "status": "provisioning", "challenge": "", "challenge_message": ""}


def error_body(code: str) -> dict[str, str]:
    return {"error": code, "message": code.lower()}


ACTIVE_KEY_STORE = {"active": {**PRIVATE_JWK, "alg": "EdDSA", "use": "sig", "kid": thumbprint()}, "retained": [], "pending": []}


@dataclass
class Scenario:
    name: str
    description: str
    onboarding: tuple[int, Any]
    agent: tuple[int, Callable[[str], Any]] | None
    # Spec-required observations. "category" uses canonical_category spelling.
    expected: dict[str, Any]
    # Requests (method, path) the emulator must observe, in order, from every
    # SDK. None means the spec only requires "no mutation": no create request.
    requests: list[tuple[str, str]] | None = None
    env: dict[str, str] = field(default_factory=dict)
    # Local key-store document; None leaves DNSID_KEY_STORE pointing at no file.
    key_store: dict[str, Any] | None = field(default_factory=lambda: ACTIVE_KEY_STORE)
    # SDK -> reason, while that SDK knowingly differs. Its failures report
    # DIVERGES, never pass; other SDKs' failures still fail, and the row fails
    # once the SDK matches so the marker gets removed.
    known_divergence: dict[str, str] = field(default_factory=dict)


ONBOARD = ("GET", "/api/v1/org/onboarding")
CREATE = ("POST", "/api/v1/agent")

SCENARIOS = [
    Scenario(
        "challenge-pending", "Ready organization; registry returns a Live proof challenge with the assigned domain.",
        (200, READY_ONBOARDING), (202, challenge_pending),
        {"ok": True, "domain": DOMAIN, "registryStatus": "challenge_pending", "state": ""},
        [ONBOARD, CREATE],
    ),
    Scenario(
        "accepted-without-domain", "Registry accepts creation without a domain; resumable error that keeps the ID.",
        (200, READY_ONBOARDING), (202, accepted_without_domain),
        {"ok": False, "resumable": True, "identityId": AGENT_ID},
        [ONBOARD, CREATE],
    ),
    Scenario(
        "onboarding-not-found", "Registry without the onboarding endpoint: UnsupportedRegistry, no mutation.",
        (404, error_body("NOT_FOUND")), None,
        {"ok": False, "category": "unsupportedregistry", "resumable": False},
        [ONBOARD],
    ),
    Scenario(
        "governance-not-started", "Onboarding without gi or governance_domain: resumable not-ready error, not UnsupportedRegistry, no mutation.",
        (200, {"org_id": ORG, "ek": {"status": "verified"}}), None,
        {"ok": False, "resumable": True},
        [ONBOARD],
    ),
    Scenario(
        "identity-selector-rejected", "DNSID_GOVERNANCE_ID in the environment: ArgumentError before any registry call.",
        (200, READY_ONBOARDING), (202, challenge_pending),
        {"ok": False, "category": "argumenterror"},
        [], env={"DNSID_GOVERNANCE_ID": GI},
        known_divergence={"typescript": "wraps the ArgumentError in a FoundryError with category `unsupported-contract`."},
    ),
    Scenario(
        "empty-provider", "Configured key store has no key: KEY_MISSING, no key generated, no registry mutation.",
        (200, READY_ONBOARDING), (202, challenge_pending),
        {"ok": False, "category": "keymissing"},
        None, key_store=None,
        known_divergence={"typescript": "marks KEY_MISSING resumable; Go and Python do not."},
    ),
    Scenario(
        "onboarding-unavailable", "Onboarding not configured (cmd/local-registry today): 503 preserved, no mutation.",
        (503, error_body("SERVICE_UNAVAILABLE")), None,
        {"ok": False, "resumable": True, "httpStatus": 503},
        [ONBOARD],
        known_divergence={"typescript": "retries 503 until the call deadline and returns `deadline` without the HTTP status; Go and Python return the 503 at once."},
    ),
    Scenario(
        "live-unavailable", "Live provisioning not configured (cmd/local-registry today): 503 preserved after one create request.",
        (200, READY_ONBOARDING), (503, lambda _: error_body("LIVE_UNAVAILABLE")),
        {"ok": False, "resumable": True, "httpStatus": 503},
        [ONBOARD, CREATE],
        known_divergence={"typescript": "retries the create request on 503 until the call deadline and returns `deadline` without the HTTP status."},
    ),
]


def canonical_category(raw: str) -> str:
    """Fold SDK-native spellings (UnsupportedRegistry, unsupported_registry, workflow-outcome)."""
    return "".join(ch for ch in raw.lower() if ch.isalnum())


class Emulator(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, scenario: Scenario) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.scenario = scenario
        self.requests: list[dict[str, Any]] = []

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    server: Emulator

    def log_message(self, *_: Any) -> None:
        pass

    def do_GET(self) -> None:
        self.handle_any()

    def do_POST(self) -> None:
        self.handle_any()

    def handle_any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self.server.requests.append({
            "method": self.command, "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "idempotencyKey": self.headers.get("Idempotency-Key"),
            "body": json.loads(raw) if raw else None,
        })
        scenario = self.server.scenario
        if (self.command, self.path) == ONBOARD:
            status, body = scenario.onboarding
        elif (self.command, self.path) == CREATE and scenario.agent:
            status, build = scenario.agent
            body = build(self.headers.get("Idempotency-Key") or "")
        else:
            status, body = 404, error_body("NOT_FOUND")
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def drivers() -> dict[str, list[str]]:
    python = str(ROOT / ".venv" / "bin" / "python")
    return {
        "go": [str(ROOT / "shims" / "go" / "foundrycreate-bin")],
        "python": [python if Path(python).exists() else sys.executable, str(ROOT / "harness" / "hosted_create_py.py")],
        "typescript": ["node", str(ROOT / "harness" / "hosted_create_ts.mjs")],
    }


def build_go() -> None:
    subprocess.run(
        ["go", "build", "-tags", "dnsid_foundry", "-o", "foundrycreate-bin", "./foundrycreate"],
        cwd=ROOT / "shims" / "go", check=True,
    )


def run_driver(command: list[str], registry_url: str, scenario: Scenario | None = None) -> dict[str, Any]:
    key_store = scenario.key_store if scenario else ACTIVE_KEY_STORE
    with tempfile.TemporaryDirectory(prefix="dnsid-hosted-create-") as home:
        key = Path(home) / "key.json"
        if key_store is not None:
            key.write_text(json.dumps(key_store))
        env = {k: v for k, v in os.environ.items() if not k.startswith("DNSID_")}
        env.update({
            "HOME": home, "USERPROFILE": home,
            "DNSID_TS_DIR": os.environ.get("DNSID_TS_DIR", ""),
            "DNSID_REGISTRY_URL": registry_url, "DNSID_API_KEY": API_KEY,
            "DNSID_KEY_STORE": str(key),
        })
        policy = Path(home) / "log-policy.txt"
        policy.write_text(json.loads((ROOT / "fixtures" / "c2sp-stream-bundle-v1.json").read_text())["policy"])
        env["DNSID_LOG_POLICY_FILE"] = str(policy)
        env.update(scenario.env if scenario else {})
        result = subprocess.run([*command, NAME], env=env, text=True, capture_output=True, timeout=120)
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"ok": False, "error": {"category": "driver_failed", "message": (result.stderr or result.stdout)[-2000:]}}


def observed(outcome: dict[str, Any]) -> dict[str, Any]:
    """Project an SDK outcome onto the fields every scenario can compare."""
    if outcome.get("ok"):
        return {k: outcome.get(k, "") for k in ("ok", "domain", "registryStatus", "state")}
    error = outcome.get("error", {})
    return {
        "ok": False, "category": canonical_category(error.get("category", "")),
        "resumable": error.get("resumable"), "httpStatus": error.get("httpStatus") or 0,
        "identityId": error.get("identityId") or "",
    }


def check_scenario(scenario: Scenario, sdks: dict[str, list[str]]) -> tuple[list[str], dict[str, Any]]:
    failures: list[str] = []
    results: dict[str, Any] = {}
    wires: dict[str, list[dict[str, Any]]] = {}
    for sdk, command in sdks.items():
        emulator = Emulator(scenario)
        thread = threading.Thread(target=emulator.serve_forever, daemon=True)
        thread.start()
        try:
            outcome = run_driver(command, emulator.url, scenario)
        finally:
            emulator.shutdown()
            emulator.server_close()
        results[sdk] = outcome
        wires[sdk] = emulator.requests
        got = observed(outcome)
        for k, want in scenario.expected.items():
            if got.get(k) != want:
                failures.append(f"{sdk}: {k}={got.get(k)!r}, want {want!r} ({outcome.get('error', {}).get('message', '')[:300]})")
        seen = [(r["method"], r["path"]) for r in emulator.requests]
        if scenario.requests is None and CREATE in seen:
            failures.append(f"{sdk}: sent a create request; scenario requires no mutation")
        elif scenario.requests is not None and seen != scenario.requests:
            failures.append(f"{sdk}: requests {seen}, want {scenario.requests}")
        for r in emulator.requests:
            if r["authorization"] != f"Bearer {API_KEY}":
                failures.append(f"{sdk}: {r['method']} {r['path']} sent Authorization {r['authorization']!r}")
            if (r["method"], r["path"]) == CREATE:
                failures.extend(f"{sdk}: {m}" for m in check_create_request(r))
    failures.extend(parity(results, wires, "category" in scenario.expected))
    return failures, results


def check_create_request(request: dict[str, Any]) -> list[str]:
    problems = []
    if request["idempotencyKey"] != registration_key():
        problems.append(f"Idempotency-Key {request['idempotencyKey']!r}, want registrationKey {registration_key()!r}")
    body = request["body"] or {}
    if body.get("name") != NAME:
        problems.append(f"body name {body.get('name')!r}, want {NAME!r}")
    public = body.get("public_key") or {}
    if (public.get("kty"), public.get("crv"), public.get("x"), "d" in public) != ("OKP", "Ed25519", PUBLIC_X, False):
        problems.append(f"body public_key {body.get('public_key')!r} is not the provider's public JWK")
    return problems


def attributed_sdk(failure: str) -> str:
    """The SDK a failure line blames: "<sdk>: ..." or "parity: <sdk> ..."."""
    return failure.removeprefix("parity: ").split(":")[0].split(" ")[0]


def comparable(outcome: dict[str, Any], with_category: bool) -> dict[str, Any]:
    # Spec 13 names only some error categories; others (for example an
    # unresolved create) are defined by resumable and facts, not a name.
    got = observed(outcome)
    if not with_category:
        got.pop("category", None)
    return got


def parity(results: dict[str, Any], wires: dict[str, list[dict[str, Any]]], with_category: bool) -> list[str]:
    """Every SDK must match the first one on outcome and on the request bodies it sent."""
    failures = []
    names = list(results)
    first = names[0]
    want = comparable(results[first], with_category)
    for sdk in names[1:]:
        got = comparable(results[sdk], with_category)
        if got != want:
            failures.append(f"parity: {sdk} outcome {got} != {first} {want}")
        bodies = [[r["body"] for r in wires[name] if (r["method"], r["path"]) == CREATE] for name in (sdk, first)]
        if bodies[0] != bodies[1]:
            failures.append(f"parity: {sdk} create bodies {bodies[0]} != {first} {bodies[1]}")
    return failures


def run_external(registry_url: str, sdks: dict[str, list[str]]) -> int:
    results = {sdk: comparable(run_driver(command, registry_url), False) for sdk, command in sdks.items()}
    print(json.dumps(results, indent=2))
    first = next(iter(results.values()))
    same = all(r == first for r in results.values())
    print("parity: identical" if same else "parity: DIFFERENT")
    return 0 if same else 1


def revisions() -> str:
    found = []
    for sdk, var in (("go", "DNSID_GO_DIR"), ("python", "DNSID_PY_DIR"), ("typescript", "DNSID_TS_DIR")):
        rev = subprocess.run(["git", "-C", os.environ.get(var, "."), "rev-parse", "--short", "HEAD"],
                             text=True, capture_output=True).stdout.strip()
        found.append(f"{sdk} `{rev or 'unknown'}`")
    return ", ".join(found)


def report(lines: list[str], path: Path | None) -> None:
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if path:
        with path.open("a") as out:
            out.write(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry-url", help="run against an external registry instead of the emulator")
    parser.add_argument("--sdk", action="append", choices=["go", "python", "typescript"], help="limit SDKs (repeatable)")
    parser.add_argument("--out", type=Path, help="append a Markdown summary to this file")
    args = parser.parse_args()

    all_drivers = drivers()
    sdks = {k: all_drivers[k] for k in (args.sdk or all_drivers)}
    if "go" in sdks:
        build_go()
    if args.registry_url:
        return run_external(args.registry_url, sdks)

    lines = ["", "## Hosted-flow parity: Known Foundry `create()`", "",
             f"SDK revisions: {revisions()}. Emulated registry; see `docs/hosted-flow-tests.md`.", "",
             "| Scenario | Result | Outcome (first SDK) | SDK categories |", "|---|---|---|---|"]
    failed = 0
    details = []
    for scenario in SCENARIOS:
        failures, results = check_scenario(scenario, sdks)
        known = [f for f in failures if attributed_sdk(f) in scenario.known_divergence]
        unexpected = [f for f in failures if f not in known]
        resolved = [sdk for sdk in scenario.known_divergence if sdk in sdks and not any(attributed_sdk(f) == sdk for f in known)]
        unexpected += [f"{sdk}: now matches; remove its known_divergence entry" for sdk in resolved]
        details.extend(f"- `{scenario.name}` known divergence ({sdk}): {why}" for sdk, why in scenario.known_divergence.items())
        details.extend(f"- `{scenario.name}` (known): {f}" for f in known)
        result = "FAIL" if unexpected else "DIVERGES (known)" if known else "pass"
        failures = unexpected
        failed += result == "FAIL"
        details.extend(f"- `{scenario.name}`: {f}" for f in failures)
        summary = json.dumps(observed(next(iter(results.values()))))
        categories = ", ".join(f"{sdk}={r.get('error', {}).get('category', '-')}" for sdk, r in results.items())
        lines.append(f"| `{scenario.name}` | {result} | `{summary}` | {categories} |")
    if details:
        lines += ["", "### Details", "", *details]
    report(lines, args.out)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
