"""Checks for shared verifier cases and native adapter dispatch."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from run import SubprocessAdapter, compare, resolve_expectation
from verification_adapters import verify_go, verify_python
from verification_vectors import load_verification_suite


class VerificationVectorsTest(unittest.TestCase):
    def setUp(self):
        self.cases = load_verification_suite()["cases"]

    def test_cases_cover_both_entrypoints_and_dependency_orders(self):
        ids = [case["id"] for case in self.cases]
        self.assertEqual(len(ids), len(set(ids)))
        for identity in ("http-410", "http-404", "http-503", "timeout", "log-unavailable"):
            for operation in ("verify", "refresh"):
                cases = [case for case in self.cases if case["input"]["identity"] == identity
                         and case["input"]["operation"] == operation
                         and case["expect"].get("agentState") in {"REVOKED", "RETIRED"}]
                self.assertEqual({case["input"]["first"] for case in cases}, {"identity", "status"})
        self.assertEqual(sum(bool(case["input"].get("olderWorker")) for case in self.cases), 2)
        self.assertTrue(any(case["expect"]["ok"] for case in self.cases))
        for case in self.cases:
            for sdk in ("go", "ts", "py"):
                expected, _ = resolve_expectation(case, sdk)
                if not expected["ok"]:
                    self.assertEqual(expected["error"], "VerificationError")
                    self.assertIn("transient", expected)
                    self.assertIn("agentState", expected)
                    self.assertIn("httpStatus", expected)
                self.assertFalse((case.get("sdk", {}).get(sdk) or {}).get("known_bug"))

    def test_python_runs_real_sync_and_async_verifiers(self):
        for case_id in ("verification-verify-valid-control",
                        "verification-refresh-http-410-REVOKED-identity-first",
                        "verification-refresh-older-active-worker-RETIRED",
                        "verification-verify-http-410-blocked-identity-first-cancel",
                        "verification-refresh-timeout-blocked-identity-first-deadline"):
            case = next(case for case in self.cases if case["id"] == case_id)
            expected, _ = resolve_expectation(case, "py")
            actual = verify_python(case["input"])
            self.assertEqual(compare(expected, actual), [], actual)

    def test_unexpected_python_failure_is_not_a_verification_rejection(self):
        case = next(case for case in self.cases if case["id"] == "verification-verify-valid-control")
        with patch("dnsid.IdentityManager.async_verify_domain",
                   new=AsyncMock(side_effect=RuntimeError("injected SDK bug"))):
            actual = verify_python(case["input"])
        self.assertEqual(actual["error"], "AdapterError")
        self.assertIn("injected SDK bug", actual["message"])

    def test_go_dispatch_keeps_ordinary_case_order(self):
        requests = [{"op": "parse"}, {"op": "verification_precedence"}]
        with (patch("verification_adapters.verify_go", return_value=[{"ok": False, "error": "VerificationError"}]) as bridge,
              patch("run.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout='[{"ok": true}]'))):
            actual = SubprocessAdapter("go", ["unused"]).run(requests)
        self.assertTrue(actual[0]["ok"])
        self.assertEqual(actual[1]["error"], "VerificationError")
        bridge.assert_called_once_with([requests[1]])

    def test_failed_go_overlay_is_not_a_compliant_rejection(self):
        with patch("verification_adapters.subprocess.run",
                   return_value=SimpleNamespace(returncode=1, stdout="", stderr="compile failed")):
            actual = verify_go([{}, {}])
        self.assertEqual(len(actual), 2)
        self.assertTrue(all(result["error"] == "AdapterError" for result in actual))


if __name__ == "__main__":
    unittest.main()
