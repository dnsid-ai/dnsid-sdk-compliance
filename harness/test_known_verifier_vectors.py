"""Self-checks for the Known Verifier conformance vector fixture."""

from __future__ import annotations

import json
import os
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "docs" / "sdk-design" / "conformance" / "known-verifier.json"
EXPECTED_URL = "https://knownsystems.ai/register"
VALID_MODES = {"STRICT", "OPTIONAL"}
VALID_REASONS = {"RECORD_NOT_FOUND", "MISSING_HTTP_SIGNATURE"}
MAX_HEADER_INSPECT_BYTES = 16 * 1024

VENDORED_SDK_LOCATIONS = (
    ("go", "DNSID_GO_DIR", pathlib.Path("testdata") / "knownverify" / "known-verifier.json"),
    ("ts", "DNSID_TS_DIR", pathlib.Path("test") / "vectors" / "known-verifier.json"),
    ("py", "DNSID_PY_DIR", pathlib.Path("tests") / "vectors" / "known-verifier.json"),
)


def _is_ows_blank(value: str) -> bool:
    return value.strip(" \t") == ""


def _materialize_http_headers(case: dict) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for k, v in case.get("headers", {}).items():
        entries.append((k, v))
    for k, v in case.get("headerEntries", []):
        entries.append((k, v))
    for k, spec in case.get("headerRepeat", {}).items():
        entries.append((k, spec["char"] * spec["count"]))
    return entries


def _has_non_blank_header(entries: list[tuple[str, str]], target: str) -> bool:
    target_lower = target.lower()
    total = 0
    for k, v in entries:
        if k.lower() != target_lower:
            continue
        total += len(v)
        if total > MAX_HEADER_INSPECT_BYTES:
            return True
        if not _is_ows_blank(v):
            return True
    return False


class TestKnownVerifierVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_bytes = FIXTURE_PATH.read_bytes()
        cls.data = json.loads(cls.raw_bytes.decode("utf-8"))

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
                elif exp["kind"] == "passthrough_hook_error":
                    self.assertNotIn("registrationUrl", exp)
                    self.assertTrue(case.get("onUnregisteredError"))
                    self.assertEqual(exp["observerCalls"], 1)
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
            "TLSError",
            "FetchPolicyDenied",
            "HTTPError",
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

        # Ensure deadline, cancellation, and hook failure propagation are covered.
        domain_kinds = {case["expect"]["kind"] for case in self.data["domainCases"]}
        self.assertTrue(
            {"passthrough_deadline_error", "passthrough_canceled_error", "passthrough_hook_error"}.issubset(
                domain_kinds
            )
        )
        hook_modes = {
            case["mode"]
            for case in self.data["domainCases"]
            if case["expect"]["kind"] == "passthrough_hook_error"
        }
        self.assertEqual(hook_modes, VALID_MODES)

    def test_partial_and_non_ows_http_headers_never_unregistered(self) -> None:
        partial_cases = []
        for case in self.data["httpCases"]:
            entries = _materialize_http_headers(case)
            has_sig = _has_non_blank_header(entries, "signature")
            has_sig_in = _has_non_blank_header(entries, "signature-input")
            if has_sig != has_sig_in:
                partial_cases.append(case)
        self.assertGreaterEqual(len(partial_cases), 6)
        for case in partial_cases:
            self.assertEqual(case["expect"]["kind"], "passthrough_error")

    def test_interoperability_edge_cases_present(self) -> None:
        http_ids = {case["id"] for case in self.data["httpCases"]}
        required_http_ids = {
            "http-multi-signature-record-not-found-optional",
            "http-multi-signature-record-not-found-strict",
            "http-repeated-blank-case-variant-headers-optional",
            "http-repeated-mixed-blank-and-value-partial-optional",
            "http-ows-at-16kib-limit-optional",
            "http-ows-over-16kib-limit-optional",
            "http-canceled-unsigned-optional",
            "http-hook-error-optional",
        }
        self.assertTrue(
            required_http_ids.issubset(http_ids),
            f"missing interoperability HTTP vectors: {required_http_ids - http_ids}",
        )

    def test_vendored_sdk_copies_match_canonical_when_present(self) -> None:
        """Whenever an SDK checkout contains a vendored copy, it MUST match canonical byte-for-byte."""
        for sdk_name, env_var, rel_path in VENDORED_SDK_LOCATIONS:
            candidates: list[pathlib.Path] = []
            env_dir = os.environ.get(env_var)
            if env_dir:
                candidates.append(pathlib.Path(env_dir) / rel_path)
            else:
                default_checkout = REPO_ROOT / "sdks" / f"dnsid-{sdk_name}" / rel_path
                candidates.append(default_checkout)
            for vendored in candidates:
                if vendored.is_file():
                    self.assertEqual(
                        vendored.read_bytes(),
                        self.raw_bytes,
                        f"vendored {sdk_name} fixture {vendored} drifted from canonical {FIXTURE_PATH}",
                    )


if __name__ == "__main__":
    unittest.main()
