import unittest

import hosted_create as h


class HostedCreateHarnessTest(unittest.TestCase):
    def test_registration_key_matches_spec_vector(self):
        # docs/sdk-design/13-known-foundry.md, Organization and Creation Replay.
        self.assertEqual(
            h.registration_key("billing-agent", "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"),
            "2sWNUpI4tnAzJ3quPrT78uJNVdo96m4En3cZsggktcA",
        )

    def test_thumbprint_of_fixed_key(self):
        self.assertEqual(h.thumbprint(), "1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y")

    def test_failures_are_attributed_to_one_sdk(self):
        self.assertEqual(h.attributed_sdk("typescript: httpStatus=0, want 503"), "typescript")
        self.assertEqual(h.attributed_sdk("parity: python outcome {...} != go {...}"), "python")

    def test_native_category_spellings_fold_together(self):
        self.assertEqual(
            {h.canonical_category(c) for c in ("UnsupportedRegistry", "unsupported_registry")},
            {"unsupportedregistry"},
        )
        self.assertEqual(h.canonical_category("workflow-outcome"), h.canonical_category("workflow_outcome"))


class ClassifyTest(unittest.TestCase):
    SDKS = {"go": [], "python": [], "typescript": []}
    TS_KNOWN = h.Scenario("s", "", (200, {}), None, {}, known_divergence={"typescript": "why"})

    def test_no_failures_pass(self):
        self.assertEqual(h.classify([], h.Scenario("s", "", (200, {}), None, {}), self.SDKS), ("pass", [], []))

    def test_known_sdk_failures_diverge_without_failing(self):
        failures = ["typescript: httpStatus=0", "parity: typescript outcome {} != go {}"]
        self.assertEqual(h.classify(failures, self.TS_KNOWN, self.SDKS), ("DIVERGES (known)", failures, []))

    def test_other_sdk_failure_still_fails(self):
        result, known, unexpected = h.classify(["typescript: x", "python: y"], self.TS_KNOWN, self.SDKS)
        self.assertEqual((result, known, unexpected), ("FAIL", ["typescript: x"], ["python: y"]))

    def test_resolved_divergence_fails_until_marker_removed(self):
        result, _, unexpected = h.classify([], self.TS_KNOWN, self.SDKS)
        self.assertEqual(result, "FAIL")
        self.assertIn("typescript: now matches", unexpected[0])

    def test_divergence_of_sdk_not_run_is_ignored(self):
        self.assertEqual(h.classify([], self.TS_KNOWN, {"go": []})[0], "pass")


if __name__ == "__main__":
    unittest.main()
