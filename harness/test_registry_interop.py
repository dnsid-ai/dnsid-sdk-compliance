import unittest

from registry_interop import check_wire, scenario


def post(path, body, key=None, dropped=False, domain="lost-issued.test"):
    return {"method": "POST", "path": path, "domain": domain, "idempotencyKey": key, "bodySha256": body, "dropped": dropped}


class CheckWireTest(unittest.TestCase):
    def log(self, api, sends, key=None):
        prefix = "/v2/agent/lost-issued.test" if api == "v2" else "/api/v1/agent/lost-issued.test"
        wrong = "/api/v1/agent" if api == "v2" else "/v2/agent"
        entries = [post(f"{prefix}/events", body, key, i == 0) for body in ("issue", "rotate") for i in range(sends)]
        entries += [post(f"{prefix}/retire", "r", key, True), post(f"{prefix}/retire", "r", key)]
        return entries + [{"method": "GET", "path": wrong, "domain": "", "idempotencyKey": None, "bodySha256": "", "dropped": False}]

    def test_v2_status_resolves_without_resend(self):
        self.assertEqual(check_wire("v2", self.log("v2", 1)), [])
        self.assertIn("resent", " ".join(check_wire("v2", self.log("v2", 2))))
        self.assertIn("Idempotency-Key", " ".join(check_wire("v2", self.log("v2", 1, key="k"))))

    def test_v1_retries_with_one_key(self):
        self.assertEqual(check_wire("v1", self.log("v1", 2, key="k")), [])
        self.assertTrue(check_wire("v1", self.log("v1", 1, key="k")))
        self.assertTrue(check_wire("v1", self.log("v1", 2)))

    def test_wrong_api_must_not_fall_back(self):
        log = self.log("v2", 1)
        self.assertTrue(check_wire("v2", log + log[-1:]))
        self.assertTrue(check_wire("v2", log[:-1]))


class ScenarioTest(unittest.TestCase):
    def test_step_ids_are_unique_and_v2_adds_replacement_checks(self):
        for api, selection in (("v1", None), ("v1", "v1"), ("v2", "v2")):
            ids = [step for step, _, _ in scenario(api, selection, "http://127.0.0.1:1")]
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual("cancel-stale-id" in ids, api == "v2")

    def test_default_selection_resumes_records_without_an_api_binding(self):
        legacy = {r["op"]: r.get("legacy") for _, r, _ in scenario("v1", None, "u") if "legacy" in r}
        self.assertEqual(legacy, {"registry_resume_issuance": True, "registry_resume_rotation": True})


if __name__ == "__main__":
    unittest.main()
