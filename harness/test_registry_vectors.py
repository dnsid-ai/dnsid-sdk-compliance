"""Fixture integrity and registry-adapter/reporting boundaries, without SDK imports."""

import base64
import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from c2sp_event_identity_check import canonical, event_id, payload, signatures_valid, unb64
from registry_adapters import _results, run_registry
from registry_vectors import CAPABILITY, VECTOR_PATH, load_registry_suite, registry_fixtures
from run import evaluate_result, run_adapter


class RegistryVectorTests(unittest.TestCase):
    def test_cases_execute_without_expected_verdicts_in_requests(self):
        suite = load_registry_suite()
        ids = [case["id"] for case in suite["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in suite["cases"]:
            with self.subTest(case=case["id"]):
                raw = json.dumps(case["input"])
                for forbidden in ("expected", "checkpointAccepted", "proofValid", "completeThroughCheckpoint"):
                    self.assertNotIn(f'"{forbidden}"', raw)
                self.assertNotIn("registryFixtures", case["display_input"])
                self.assertIn("spec_ref", case)
        repeated = next(case for case in suite["cases"] if case["id"] == "registry-confirmation-repeat-calls")
        self.assertEqual(repeated["expect"], {"ok": True, "confirmed": True, "confirmations": [True, True], "lastError": "none"})
        for confirmations in ([True, False], [False, True]):
            actual = {**repeated["expect"], "confirmations": confirmations}
            self.assertEqual(evaluate_result(repeated, "go", actual)[0], "FAIL")
        self.assertEqual({case["input"]["registryCase"]["kind"] for case in suite["cases"]}, {"client", "workflow", "confirmation"})
        for workflow in ("issuance", "rotation"):
            for suffix in ("wrapped-needs-confirmation", "resume-rejects-changed-url", "resume-rejects-changed-api",
                           "resume-rejects-changed-stream", "ack-restart-observes", "lost-recovers-later-head", "v1-keyed-replay"):
                self.assertIn(f"registry-{workflow}-{suffix}", ids)

    def test_issuance_and_rotation_have_real_matching_signatures(self):
        fixture = registry_fixtures()
        entries = [json.loads(unb64(fixture[name])) for name in ("issuance", "rotation")]
        for entry, roles in zip(entries, ({"ae": 0, "op": 1}, {"prev_op": 1, "new_op": 2}), strict=True):
            for role, key in roles.items():
                public = Ed25519PublicKey.from_public_bytes(unb64(fixture["keys"][key]["public"]["x"]))
                public.verify(unb64(entry["sigs"][role]["sig"]), canonical(payload(entry)))
        self.assertEqual(entries[1]["prev_event_id"], event_id(entries[0]))
        partial = json.loads(unb64(fixture["partialIssuance"]))
        self.assertEqual(set(partial["sigs"]), {"ae"})
        self.assertEqual(payload(partial), payload(entries[0]))
        self.assertEqual(payload(json.loads(unb64(fixture["partialRotation"]))), payload(entries[1]))

    def test_same_logical_id_case_uses_two_valid_distinct_complete_entries(self):
        fixture = registry_fixtures()
        original = json.loads(unb64(fixture["es256Original"]))
        alternate = json.loads(unb64(fixture["evidence"]["alternate"]["entries"][0]["entry"]))
        self.assertNotEqual(canonical(original), canonical(alternate))
        self.assertEqual(event_id(original), event_id(alternate))
        for entry in (original, alternate):
            self.assertTrue(signatures_valid(entry, {"ae": entry["ek"], "op": entry["ku"]}))

    def test_checkpoints_have_real_log_and_witness_signatures(self):
        fixture = registry_fixtures()
        log_key = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32).public_key()
        witness_key = Ed25519PrivateKey.from_private_bytes(bytes([5]) * 32).public_key()
        for name, evidence in fixture["evidence"].items():
            with self.subTest(evidence=name):
                text, signatures = evidence["checkpoint"].split("\n\n")
                log_line, witness_line = signatures.strip().splitlines()
                signed = (text + "\n").encode()
                log_signature = base64.b64decode(log_line.split()[-1])[4:]
                witness = base64.b64decode(witness_line.split()[-1])
                if name == "invalid":
                    with self.assertRaises(InvalidSignature):
                        log_key.verify(log_signature, signed)
                else:
                    log_key.verify(log_signature, signed)
                    witness_key.verify(witness[12:], f"cosignature/v1\ntime {int.from_bytes(witness[4:12], 'big')}\n".encode() + signed)
                    self.assertEqual(int(text.splitlines()[1]), len(evidence["entries"]))

    def test_bad_fixture_schema_or_evidence_name_is_not_silently_used(self):
        original = json.loads(VECTOR_PATH.read_text())
        for mutate, reason in (
            (lambda doc: doc.update(schemaVersion=2), "unsupported registry-management fixture schema"),
            (lambda doc: doc["cases"].append(copy.deepcopy(doc["cases"][0])), "duplicate registry-management case"),
            (lambda doc: doc["cases"][0].update(evidence="misspelled"), "unknown registry evidence"),
        ):
            doc = copy.deepcopy(original)
            mutate(doc)
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "vectors.json"
                path.write_text(json.dumps(doc))
                with patch("registry_vectors.VECTOR_PATH", path), self.assertRaisesRegex(ValueError, reason):
                    load_registry_suite()

    def test_missing_and_broken_adapters_cannot_pass_any_registry_case(self):
        for case in load_registry_suite()["cases"]:
            with self.subTest(case=case["id"]):
                missing = {"ok": False, "error": "CapabilityMissing", "capability": CAPABILITY}
                self.assertEqual(evaluate_result(case, "go", missing)[0], "MISSING")
                self.assertEqual(evaluate_result(case, "go", {"ok": False, "error": "AdapterError"})[0], "FAIL")

    def test_native_process_failure_and_timeout_remain_adapter_errors(self):
        for result in (SimpleNamespace(returncode=1, stderr="compile failed"), subprocess.TimeoutExpired("node", 180)):
            context = patch("registry_adapters.subprocess.run", side_effect=result) if isinstance(result, Exception) else patch("registry_adapters.subprocess.run", return_value=result)
            with context:
                actual = run_registry("ts", [{}])
                self.assertEqual(actual[0]["error"], "AdapterError")
        for raw in ('{}', '[]', '[1]'):
            with self.assertRaises(ValueError):
                _results(raw, 1)

    def test_dispatch_preserves_order_and_does_not_send_management_to_wire_shims(self):
        adapter = SimpleNamespace(name="go", run=Mock(return_value=[{"ok": True, "value": "ordinary"}]))
        request = {"op": "registry_management", "registryCase": {"id": "test"}}
        with patch("run.run_registry", return_value=[{"ok": True, "value": "registry"}]) as native:
            actual = run_adapter(adapter, [request, {"op": "parse"}])
            self.assertEqual([item["value"] for item in actual], ["registry", "ordinary"])
            adapter.run.assert_called_once_with([{"op": "parse"}])
            native.assert_called_once_with("go", [request])
        adapter.run.reset_mock()
        with patch("run.run_registry", return_value=[{"ok": True}]):
            run_adapter(adapter, [request])
            adapter.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
