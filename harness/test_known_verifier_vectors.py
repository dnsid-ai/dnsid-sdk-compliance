"""Self-checks for the Known Verifier conformance vector fixture."""

from __future__ import annotations

import json
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "docs" / "sdk-design" / "conformance" / "known-verifier.json"
EXPECTED_URL = "https://knownsystems.ai/register"
VALID_MODES = {"STRICT", "OPTIONAL"}
VALID_REASONS = {"RECORD_NOT_FOUND", "MISSING_HTTP_SIGNATURE"}


def _is_ows_blank(value: str) -> bool:
    return value.strip(" \t") == ""


class TestKnownVerifierVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    def test_top_level_metadata_and_url(self) -> None:
        self.assertEqual(self.data["schemaVersion"], 1)
        self.assertEqual(self.data["registrationUrl"], EXPECTED_URL)
        spec_path = (FIXTURE_PATH.parent / self.data["spec"]).resolve()
        self.assertTrue(spec_path.is_file(), f"referenced spec missing: {spec_path}")

    def test_unique_case_ids(self) -> None:
        ids: list[str] = []
        for group in ("domainCases", "httpCases", "sequenceCases", "constructorCases"):
            self.assertGreater(len(self.data[group]), 0, f"empty group: {group}")
            for case in self.data[group]:
                ids.append(case["id"])
        self.assertEqual(len(ids), len(set(ids)), "duplicate case IDs")

    def test_unregistered_cases_use_fixed_url_and_valid_reason(self) -> None:
        seen_reasons: set[str] = set()
        for group in ("domainCases", "httpCases"):
            for case in self.data[group]:
                self.assertIn(case["mode"], VALID_MODES)
                exp = case["expect"]
                if exp["kind"] == "unregistered_error" or (
                    exp["kind"] == "outcome" and exp.get("status") == "UNREGISTERED"
                ):
                    self.assertEqual(exp["registrationUrl"], EXPECTED_URL)
                    self.assertIn(exp["reason"], VALID_REASONS)
                    seen_reasons.add(exp["reason"])
                    self.assertEqual(exp["observerCalls"], 1)
                    if exp["kind"] == "unregistered_error":
                        self.assertIs(exp["transient"], False)
                        self.assertEqual(case["mode"], "STRICT")
                    else:
                        self.assertIs(exp["allowed"], True)
                        self.assertEqual(case["mode"], "OPTIONAL")
                else:
                    self.assertNotIn("registrationUrl", exp)
                    self.assertEqual(exp.get("observerCalls", 0), 0)
        self.assertEqual(seen_reasons, VALID_REASONS)

    def test_sequence_and_constructor_cases_are_valid(self) -> None:
        for seq in self.data["sequenceCases"]:
            self.assertIn(seq["mode"], VALID_MODES)
            self.assertGreaterEqual(len(seq["steps"]), 2)
            running_total = 0
            for step in seq["steps"]:
                exp = step["expect"]
                delta = exp["observerCallsDelta"]
                running_total += delta
                self.assertEqual(exp["observerCallsTotal"], running_total)
                if exp["kind"] == "unregistered_error" or (
                    exp["kind"] == "outcome" and exp.get("status") == "UNREGISTERED"
                ):
                    self.assertEqual(exp["registrationUrl"], EXPECTED_URL)
                    self.assertIn(exp["reason"], VALID_REASONS)
                    self.assertEqual(delta, 1)
                    if exp["kind"] == "unregistered_error":
                        self.assertIs(exp["transient"], False)
                else:
                    self.assertNotIn("registrationUrl", exp)
                    self.assertEqual(delta, 0)

        for ctor in self.data["constructorCases"]:
            self.assertEqual(ctor["expect"]["kind"], "argument_error")
            self.assertIn("id", ctor)
            self.assertIn("description", ctor)

    def test_non_conflation_coverage_in_optional_mode(self) -> None:
        optional_passthrough_codes = {
            case["expect"]["code"]
            for case in self.data["domainCases"]
            if case["mode"] == "OPTIONAL" and case["expect"]["kind"] == "passthrough_error"
        }
        required = {
            "DNSResolution",
            "DNSSECFailed",
            "RecordInvalid",
            "SignatureInvalid",
            "KeyNotFound",
            "JWKSUnavailable",
            "StatusUnavailable",
            "StatusNotActive",
            "KeyAgeExceeded",
            "LogError",
            "CounterpartyNotAccepted",
        }
        self.assertTrue(
            required.issubset(optional_passthrough_codes),
            f"missing optional-mode passthrough coverage: {required - optional_passthrough_codes}",
        )
        # Ensure StatusNotActive covers both REVOKED and RETIRED and LogError covers TERMINAL_STATE.
        agent_states = {
            case["expect"].get("agentState")
            for case in self.data["domainCases"]
            if case["expect"].get("code") == "StatusNotActive"
        }
        self.assertTrue({"REVOKED", "RETIRED"}.issubset(agent_states))
        log_categories = {
            case["expect"].get("errorCategory")
            for case in self.data["domainCases"]
            if case["expect"].get("code") == "LogError"
        }
        self.assertIn("TERMINAL_STATE", log_categories)

    def test_partial_and_non_ows_http_headers_never_unregistered(self) -> None:
        partial_cases = []
        for case in self.data["httpCases"]:
            headers = {k.lower(): v for k, v in case["headers"].items()}
            has_sig = "signature" in headers and not _is_ows_blank(headers["signature"])
            has_sig_in = "signature-input" in headers and not _is_ows_blank(headers["signature-input"])
            if has_sig != has_sig_in:
                partial_cases.append(case)
        self.assertGreaterEqual(len(partial_cases), 4)
        for case in partial_cases:
            self.assertEqual(case["expect"]["kind"], "passthrough_error")


if __name__ == "__main__":
    unittest.main()
