"""Shared management scripts and signed evidence; no SDK imports or verdict engine."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

from generate_c2sp_fixtures import b64, canonical, edsign, event_id, package_case, payload, unb64

ROOT = Path(__file__).resolve().parents[1]
VECTOR_PATH = ROOT / "docs/sdk-design/conformance/registry-management.json"
CAPABILITY = "registry_management"


def registry_fixtures() -> dict:
    corpus = json.loads((ROOT / "fixtures/c2sp-lifecycle-selection-logical-v1.json").read_text())["cases"]
    template = corpus["byte-identical-complete-entry-is-applied-once"]
    issuance = json.loads(unb64(template["entries"][0]["entry"]))
    rotation = json.loads(unb64(template["entries"][2]["entry"]))
    unrelated = unb64(corpus["unrelated-and-malformed-candidates-do-not-poison-domain"]["entries"][0]["entry"])
    # Full publication verification requires a domain-valued GI, not the hash corpus label.
    issuance["gi"] = "example.test"
    for role, seed in (("ae", 1), ("op", 2)):
        issuance["sigs"][role]["sig"] = b64(edsign(seed, canonical(payload(issuance))))
    rotation["prev_event_id"] = event_id(issuance)
    for role, seed in (("prev_op", 2), ("new_op", 3)):
        rotation["sigs"][role]["sig"] = b64(edsign(seed, canonical(payload(rotation))))
    partial = copy.deepcopy(issuance)
    del partial["sigs"]["op"]
    unsigned_rotation = copy.deepcopy(rotation)
    del unsigned_rotation["sigs"]

    def raw_evidence(value):
        return {key: value[key] for key in ("policy", "checkpoint", "entityJwk")} | {
            "entries": [{key: item[key] for key in ("index", "entry", "proof")} for item in value["entries"]],
        }

    def evidence(entries):
        return raw_evidence(package_case(template, [(raw, str(i), True) for i, raw in enumerate(entries)]))

    full_issuance, full_rotation = canonical(issuance), canonical(rotation)
    included = evidence([full_issuance])
    rotated = evidence([full_issuance, full_rotation])
    invalid = copy.deepcopy(rotated)
    # Keep valid entries, but invalidate the signed checkpoint's authenticated root.
    lines = invalid["checkpoint"].splitlines()
    lines[2] = base64.b64encode(bytes(32)).decode()
    invalid["checkpoint"] = "\n".join(lines) + "\n"
    for item in invalid["entries"]:
        proof = unb64(item["proof"]).decode()
        proof = proof.replace(rotated["checkpoint"], invalid["checkpoint"])
        item["proof"] = b64(proof.encode())
    es256 = corpus["es256-signature-only-copy-is-applied-once"]
    alternate = raw_evidence(package_case(es256, [(unb64(es256["entries"][1]["entry"]), "alternate", True)]))
    keys = []
    for seed, public in ((1, template["entityJwk"]), (2, template["operationalJwk"]), (3, rotation["new_ku"])):
        keys.append({"kid": public["kid"], "seed": b64(bytes([seed]) * 32), "public": public})
    lr = template["lr"]
    publication = {
        "publish_profile": "dnsid-draft-01", "governance_id": "example.test",
        "ek_url": "https://example.test/ek", "ku_url": "https://agent.example/ku",
        "log_ref": lr, "status_url": "https://agent.example/su",
    }
    return {
        "domain": template["domain"], "governanceId": "example.test", "lr": lr,
        "registryUrl": "https://registry.example", "nowMs": template["checkpointIntegrationTimeMs"],
        "keys": keys, "partialIssuance": b64(canonical(partial)),
        "partialRotation": b64(canonical(unsigned_rotation)),
        "issuance": b64(full_issuance), "rotation": b64(full_rotation),
        "detail": {"id": template["domain"], "domain": template["domain"], "managed": "dnsid",
                   "status": "REGISTERED", "publication_config": publication},
        "evidence": {
            "empty": evidence([]), "genesis": included, "rotation": rotated,
            "later": evidence([full_issuance, full_rotation, unrelated]),
            "invalid": invalid, "alternate": alternate,
        },
        "es256Original": es256["entries"][0]["entry"],
    }


def load_registry_suite() -> dict:
    doc = json.loads(VECTOR_PATH.read_text())
    if doc["schemaVersion"] != 1:
        raise ValueError("unsupported registry-management fixture schema")
    fixtures = registry_fixtures()
    cases = []
    seen = set()
    for case in doc["cases"]:
        if case["id"] in seen:
            raise ValueError(f"duplicate registry-management case {case['id']}")
        seen.add(case["id"])
        script = {key: value for key, value in case.items() if key not in {"expected", "description", "specRef"}}
        for field in ("reply", "detailReply"):
            reply = script.get(field, {})
            if "bodyFixture" in reply:
                reply["body"] = copy.deepcopy(fixtures["detail"])
                name = reply.pop("bodyFixture")
                if name not in {"creation", "detail"}:
                    raise ValueError(f"unknown registry body fixture {name}")
                if name == "creation":
                    reply["body"]["managed"] = True
        if script["kind"] not in {"client", "confirmation", "workflow"}:
            raise ValueError(f"unknown registry-management script kind {script['kind']}")
        for stage in [script, *script.get("steps", [])]:
            if "evidence" in stage and stage["evidence"] not in {
                "pending", "included", "later_head", "invalid_checkpoint", "same_id_different_bytes", "wrong_stream",
            }:
                raise ValueError(f"unknown registry evidence {stage['evidence']}")
            if "action" in stage and stage["action"] not in {"begin", "resume"}:
                raise ValueError(f"unknown registry action {stage['action']}")
        cases.append({
            "id": case["id"], "description": case["description"], "spec_ref": case["specRef"],
            "op": "registry_management", "input": {"registryCase": script, "registryFixtures": fixtures},
            "display_input": {"registryCase": script, "evidenceSource": "harness/registry_vectors.py"},
            "expect": case["expected"],
        })
    return {"suite": "registry-management", "path": str(VECTOR_PATH.relative_to(ROOT)), "cases": cases}
