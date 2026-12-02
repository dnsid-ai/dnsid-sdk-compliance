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


if __name__ == "__main__":
    unittest.main()
