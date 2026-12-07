#!/usr/bin/env python3
"""Runs each SDK against live v1 and v2 registries and checks one shared scenario.

Each run starts registry/compose.yaml for one API, sends the scenario's ordered
operations to one SDK shim process, then checks the shim's reported facts and
the management requests the proxy recorded. Requires Docker and host port 443.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "registry" / "compose.yaml"
PROJECT = "dnsid-registry-interop"
IMAGES = {
    "v1": "ghcr.io/identity-digital/dnsid-local-registry@sha256:aa6c295e87f8ccd0d684d0c1cdcd9b49963da9c84d72c5daa5df8d067f0e9924",
    # dnsid-ai/server sha-9101bc3 (main after #255).
    "v2": "ghcr.io/dnsid-ai/server@sha256:f4c39c7bb0676ca30d7f858571459cc3f66a1cdcc79b972a557ae7229420a975",
}
ZONES = {"v1": "dev.dnsid.test", "v2": "test"}
POLICY_PATHS = {"v1": "/dnsid-policy", "v2": "/tlog/dnsid-policy"}
STATUS = {"v1": {"published": "READY"}, "v2": {"published": "ACTIVE"}}


def scenario(api: str, selection: str | None, url: str):
    """Returns [(step id, request, check)]; check(result, results) returns problems."""
    v2 = api == "v2"
    zone = ZONES[api]
    legacy = selection is None  # Saved records without an API binding must resume as v1.
    domains = {name: f"{name}.{zone}" for name in ("lost-issued", "revoked", "listed", "listed-b")}
    domains["listed-2"] = domains["listed"]
    steps = []

    def step(id_, op, check=None, **request):
        steps.append((id_, {"op": op, **request}, check or (lambda r, rs: [])))

    def expect(**want):
        return lambda r, rs: [f"{k}: expected {v!r}, got {r.get(k)!r}" for k, v in want.items() if r.get(k) != v]

    def same_id(other, equal=True):
        def check(r, rs):
            if (r.get("id") == rs[other].get("id")) != equal:
                return [f"id {r.get('id')!r} {'differs from' if equal else 'repeats'} {other} id {rs[other].get('id')!r}"]
            return []
        return check

    def both(*checks):
        return lambda r, rs: [p for c in checks for p in c(r, rs)]

    def register(id_, name, check=None):
        key = {} if v2 else {"idempotencyKey": f"create-{name}"}
        step(id_, "registry_register", check, name=name, domain=domains[name], **key)

    registered = expect(ok=True, registryApi=api, registryUrl=url, logRefBound=True)
    published = expect(ok=True, status=STATUS[api]["published"], logRefMatches=True, jwsVerified=True)

    if v2:
        register("register-lost-response", "lost-issued", expect(ok=False))
        step("status-after-lost-response", "registry_status", expect(ok=True, found=True), name="lost-issued")
        register("register-replay", "lost-issued", both(registered, same_id("status-after-lost-response")))
    else:
        register("register", "lost-issued", registered)
        register("register-replay", "lost-issued", both(registered, same_id("register")))
    step("issue-lost-response", "registry_issue", expect(ok=True, activated=False), name="lost-issued")
    step("resume-issuance", "registry_resume_issuance", expect(ok=True, accepted=True, sameBytes=True, registryApi=api),
         name="lost-issued", legacy=legacy)
    step("publication", "registry_publication", published, name="lost-issued")
    step("rotate-lost-response", "registry_rotate", expect(ok=True, activated=False, paused=True, signerUnchanged=True),
         name="lost-issued")
    step("resume-rotation", "registry_resume_rotation",
         expect(ok=True, activated=True, paused=False, signerIsNew=True, sameBytes=True, registryApi=api),
         name="lost-issued", legacy=legacy)
    step("publication-after-rotation", "registry_publication", published, name="lost-issued")
    step("history", "registry_history", expect(ok=True, events=["ISSUANCE", "KEY_ROTATION"]), name="lost-issued")
    step("retire-lost-response", "registry_retire", expect(ok=False), name="lost-issued")
    step("status-retired", "registry_status", expect(ok=True, found=True, status="RETIRED"), name="lost-issued", until="RETIRED")
    step("retire-retry", "registry_retire", expect(ok=True), name="lost-issued")
    step("history-retired", "registry_history", expect(ok=True, events=["ISSUANCE", "KEY_ROTATION", "RETIREMENT"]),
         name="lost-issued", minEvents=3)

    register("register-revoked", "revoked", registered)
    step("issue-revoked", "registry_issue", expect(ok=True), name="revoked")
    step("resume-revoked", "registry_resume_issuance", expect(ok=True, accepted=True), name="revoked")
    step("revoke", "registry_revoke", expect(ok=True), name="revoked")
    step("status-revoked", "registry_status", expect(ok=True, status="REVOKED"), name="revoked", until="REVOKED")
    step("history-revoked", "registry_history", expect(ok=True, events=["ISSUANCE", "REVOCATION"]), name="revoked", minEvents=2)

    # Lists show registrations that have not ended, so two fresh ones exercise the cursor.
    register("register-listed", "listed", registered)
    register("register-listed-b", "listed-b", registered)

    def listed(r, rs):
        if not r.get("ok"):
            return [f"list failed: {r.get('message')}"]
        rows = r["rows"]
        problems = ["page exceeded its limit"] * r["overLimit"] + ["a cursor repeated"] * r["repeatedCursor"]
        if len({row["id"] for row in rows}) != len(rows):
            problems.append("a registration was listed twice")
        for name, id_step in (("listed", "register-listed"), ("listed-b", "register-listed-b")):
            want = (rs[id_step].get("id"), domains[name])
            if want not in {(row["id"], row["domain"]) for row in rows}:
                problems.append(f"{name} {want} not listed")
        return problems

    step("list-one-per-page", "registry_list", listed, limit=1)
    step("wrong-api", "registry_wrong_api", expect(ok=False))
    step("cancel", "registry_cancel", expect(ok=True), name="listed")
    step("cancel-listed-b", "registry_cancel", expect(ok=True), name="listed-b")
    if v2:
        step("status-cancelled", "registry_status", expect(ok=True, found=False), name="listed")
        step("cancel-retry", "registry_cancel", expect(ok=True), name="listed")
        register("register-replacement", "listed-2", both(registered, same_id("register-listed", equal=False)))
        step("cancel-stale-id", "registry_cancel", expect(ok=False, code="wrong_state", replaced=True), name="listed")
        step("status-replacement", "registry_status", both(expect(ok=True, found=True), same_id("register-replacement")),
             name="listed-2")
        step("cancel-replacement", "registry_cancel", expect(ok=True), name="listed-2")
    return steps


def check_wire(api: str, log: list[dict]) -> list[str]:
    """Checks the management requests behind the lost responses."""
    problems = []
    lost = [e for e in log if e["domain"].startswith("lost-issued.") and e["method"] == "POST"]
    submissions = defaultdict(list)
    for entry in lost:
        if entry["path"].endswith("/events"):
            submissions[entry["bodySha256"]].append(entry)
    if len(submissions) != 2:
        problems.append(f"expected 2 distinct lifecycle submissions (issuance, rotation), got {len(submissions)}")
    for entries in submissions.values():
        if api == "v2" and len(entries) != 1:
            problems.append(f"v2 resent a submission {len(entries)} times; status must resolve a lost response")
        if api == "v1":
            keys = {e["idempotencyKey"] for e in entries}
            if len(entries) < 2 or None in keys or len(keys) != 1:
                problems.append(f"v1 retry must resend the same bytes with one Idempotency-Key, got {len(entries)} sends with {keys}")
    retires = [e for e in lost if e["path"].endswith("/retire")]
    if len(retires) != 2 or not retires[0]["dropped"]:
        problems.append(f"expected the lost retirement and one retry, got {len(retires)} retire requests")
    if api == "v2" and any(e["idempotencyKey"] for e in log):
        problems.append("a v2 request carried Idempotency-Key")
    wrong = "/api/v1/agent" if api == "v2" else "/v2/agent"
    probes = [e for e in log if e["method"] == "GET" and e["path"] == wrong]
    if len(probes) != 1:
        problems.append(f"wrong API selection sent {len(probes)} requests to {wrong}, expected 1 and no fallback")
    return problems


class Stack:
    def __init__(self, api: str, work: Path):
        self.api, self.work = api, work
        self.mgmt = os.environ.get("DNSID_MGMT_PORT", "18080")
        self.dns = os.environ.get("DNSID_DNS_PORT", "15353")
        self.url = f"http://127.0.0.1:{self.mgmt}"
        self.env = {
            **os.environ, "DNSID_API": api, "DNSID_CERT_DIR": str(work), "DNSID_MGMT_PORT": self.mgmt, "DNSID_DNS_PORT": self.dns,
            "DNSID_V1_IMAGE": os.environ.get("DNSID_V1_IMAGE", IMAGES["v1"]),
            "DNSID_V2_IMAGE": os.environ.get("DNSID_V2_IMAGE", IMAGES["v2"]),
        }

    def compose(self, *args, check=True):
        return subprocess.run(["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE), "--profile", self.api, *args],
                              env=self.env, check=check, capture_output=True, text=True)

    def start(self, domains: list[str]) -> Path:
        self.compose("down", "--volumes", "--remove-orphans", check=False)
        if self.api == "v2":
            names = ",".join(f"DNS:{name}" for name in ["registry.test", *domains])
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=registry.test",
                            "-addext", f"subjectAltName={names}", "-keyout", str(self.work / "tls-key.pem"),
                            "-out", str(self.work / "tls.pem")], check=True, capture_output=True)
            for path in self.work.iterdir():
                path.chmod(0o644)  # The proxy container reads these as another user.
        self.work.chmod(0o755)
        result = self.compose("up", "--detach", "--wait", check=False)
        if result.returncode:
            raise RuntimeError(f"registry stack did not start:\n{result.stderr}\n{self.logs()}")
        if self.api == "v1":
            self.compose("cp", "registry-v1:/state/certs/root-ca.pem", str(self.work / "ca.pem"))
            return self.work / "ca.pem"
        return self.work / "tls.pem"

    def get(self, path: str) -> bytes:
        with urllib.request.urlopen(self.url + path, timeout=10) as response:
            return response.read()

    def logs(self) -> str:
        return self.compose("logs", "--no-color", check=False).stdout

    def stop(self):
        self.compose("down", "--volumes", "--remove-orphans", check=False)


def shim_command(sdk: str) -> tuple[list[str], dict]:
    if sdk == "go":
        return [os.environ.get("DNSID_GO_REGISTRY_SHIM", str(ROOT / "shims" / "go" / "registry-interop"))], {}
    if sdk == "ts":
        ts_dir = os.environ.get("DNSID_TS_DIR", str(Path.home() / "dnsid-ts"))
        return ["node", str(ROOT / "shims" / "ts" / "registry-interop.mjs")], {"DNSID_TS_DIR": ts_dir}
    return [sys.executable, str(ROOT / "harness" / "registry_py.py")], {}


def run_one(sdk: str, api: str, selection: str | None, verbose: bool) -> list[tuple[str, list[str]]]:
    with tempfile.TemporaryDirectory(prefix="dnsid-registry-") as tmp:
        stack = Stack(api, Path(tmp))
        url = stack.url
        steps = scenario(api, selection, url)
        domains = sorted({r["domain"] for _, r, _ in steps if "domain" in r})
        try:
            ca = stack.start(domains)
            opened = {
                # Both local registries accept any bearer token; dnsid-go requires one for v1 writes.
                "op": "registry_open", "registryUrl": url, "api": selection, "effectiveApi": api, "token": "local-test",
                "dnsServer": f"127.0.0.1:{stack.dns}", "caBundle": str(ca), "privateAddressHosts": [".test"],
                "policy": stack.get(POLICY_PATHS[api]).decode(),
            }
            cmd, env = shim_command(sdk)
            started = time.monotonic()
            proc = subprocess.run(cmd, input=json.dumps([opened, *(r for _, r, _ in steps)]), capture_output=True, check=False,
                                  text=True, env={**os.environ, **env}, timeout=900)
            if proc.returncode:
                raise RuntimeError(f"{sdk} shim exited {proc.returncode}: {proc.stderr.strip()[-4000:]}")
            results = json.loads(proc.stdout)
            if verbose:
                print(f"{sdk} {api} {selection or 'default'}: {time.monotonic() - started:.0f}s", file=sys.stderr)
            outcomes = [("open", [] if results[0].get("ok") else [results[0].get("message", "open failed")])]
            by_id = {}
            for (id_, request, check), result in zip(steps, results[1:]):
                by_id[id_] = result
                problems = check(result, by_id)
                if problems and result.get("ok") is False and result.get("message"):
                    problems.append(f"{result.get('error')}: {result['message']}")
                outcomes.append((id_, problems))
            outcomes.append(("wire", check_wire(api, json.loads(stack.get("/__proxy/log")))))
            if verbose and any(p for _, p in outcomes):
                print(stack.logs()[-8000:], file=sys.stderr)
            return outcomes
        except Exception as exc:  # noqa: BLE001 - one broken run must not hide the others
            return [("run", [f"{type(exc).__name__}: {exc}"])]
        finally:
            stack.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdks", default="go,ts,py")
    parser.add_argument("--apis", default="v1,v2")
    parser.add_argument("--out")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    runs = [(sdk, api, selection) for sdk in args.sdks.split(",") for api in args.apis.split(",")
            for selection in ([None, "v1"] if api == "v1" else ["v2"])]
    columns, rows, failures = [], {}, []
    for sdk, api, selection in runs:
        column = f"{sdk} {api}" + (" (default)" if selection is None else "")
        columns.append(column)
        for step_id, problems in run_one(sdk, api, selection, args.verbose):
            rows.setdefault(step_id, {})[column] = "FAIL" if problems else "PASS"
            failures += [f"- `{step_id}` — {column}: {problem}" for problem in problems]
    lines = ["# Registry server interop", "", "| Step | " + " | ".join(columns) + " |", "|---" * (len(columns) + 1) + "|"]
    lines += [f"| {step} | " + " | ".join(cells.get(c, "—") for c in columns) + " |" for step, cells in rows.items()]
    if failures:
        lines += ["", "## Failures", "", *failures]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.out:
        Path(args.out).write_text(report)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
