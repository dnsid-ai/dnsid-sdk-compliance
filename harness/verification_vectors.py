"""Shared full-verifier failure-precedence cases, not a model of the decision."""


def load_verification_suite() -> dict:
    cases = []

    def add(identity, status, code, *, transient=False, state=None, http=None,
            orders=("identity", "status"), stop=None):
        for operation in ("verify", "refresh"):
            for first in orders:
                expected = {
                    "ok": False, "error": "VerificationError", "code": code,
                    "transient": transient, "agentState": state, "httpStatus": http,
                    "statusFetched": identity not in {"signature", "ek-http-410"},
                }
                if state:
                    expected["cachedActive"] = False
                suffix = f"-{stop}" if stop else ""
                cases.append({
                    "id": f"verification-{operation}-{identity}-{status}-{first}-first{suffix}",
                    "description": f"{identity} versus {status}; {first} completes first{suffix}",
                    "spec_ref": "sdk-design/01-core-identity-manager.md §Verification Failure Precedence",
                    "tags": ["required", "security", "error-precedence"],
                    "op": "verification_precedence",
                    "input": {"identity": identity, "status": status, "first": first,
                              "operation": operation, "stop": stop},
                    "expect": expected,
                })
                py_expect = {"syncMatchesAsync": True}
                if state:
                    py_expect["syncCachedActive"] = False
                cases[-1]["sdk"] = {"py": {"expect": py_expect}}
                if stop:
                    expected.update(invocationEnded=True, callerCancelled=stop == "cancel",
                                    identityDelivered=True, withinBudget=True)
                    cases[-1]["sdk"].update({
                        "ts": {"expect": {"code": "RecordInvalid"},
                               "note": "Native invocation cancellation/deadline code is transient RecordInvalid."},
                        "py": {"expect": {"code": "Cancelled" if stop == "cancel" else "DeadlineExceeded",
                                          "syncMatchesAsync": True},
                               "note": "Cooperative sync cancellation and async CancelledError normalize to Cancelled; deadlines use DeadlineExceeded."},
                    })

    for identity, status in (
        ("http-410", "REVOKED"), ("http-404", "RETIRED"),
        ("timeout", "REVOKED"), ("http-503", "REVOKED"),
        ("log-unavailable", "REVOKED"), ("log-unavailable", "RETIRED"),
    ):
        add(identity, status, "StatusNotActive", state=status)
    for status in ("ACTIVE", "malformed", "unavailable", "stale"):
        add("http-410", status, "HTTPError", http=410)
    for identity, code in (("timeout", "JWKSUnavailable"), ("log-unavailable", "LogError")):
        for status in ("ACTIVE", "malformed", "unavailable", "stale"):
            add(identity, status, code, transient=True)
    for identity, code in (("tls", "TLSError"), ("policy", "FetchPolicyDenied"),
                           ("invalid-keys", "RecordInvalid"),
                           ("log-integrity", "LogError"), ("key-age", "KeyAgeExceeded")):
        # An inactive status may cancel identity before a permanent failure is
        # observed. Do not require discovery of a failure after that cancellation.
        add(identity, "unavailable", code)
        add(identity, "REVOKED", code, orders=("identity",))
    for identity, code, http in (("signature", "SignatureInvalid", None),
                                 ("ek-http-410", "HTTPError", 410)):
        add(identity, "REVOKED", code, http=http, orders=("identity",))
    for identity in ("http-410", "timeout", "log-unavailable"):
        for stop in ("cancel", "deadline"):
            add(identity, "blocked", "Cancelled" if stop == "cancel" else "DeadlineExceeded",
                transient=True, orders=("identity",), stop=stop)
    for status, code, state, transient in (
        ("REVOKED", "StatusNotActive", "REVOKED", False),
        ("malformed", "RecordInvalid", None, False),
        ("unavailable", "StatusUnavailable", None, True),
    ):
        add("valid", status, code, state=state, transient=transient)
    for operation in ("verify", "refresh"):
        cases.append({
            "id": f"verification-{operation}-valid-control",
            "description": "Valid signed evidence and ACTIVE status succeed through the real verifier",
            "spec_ref": "sdk-design/01-core-identity-manager.md §VerifyDomain",
            "tags": ["required", "happy-path"], "op": "verification_precedence",
            "input": {"identity": "valid", "status": "ACTIVE", "first": "identity",
                      "operation": operation, "stop": None},
            "expect": {"ok": True, "statusFetched": True, "cachedActive": True},
            "sdk": {"py": {"expect": {"syncMatchesAsync": True, "syncCachedActive": True}}},
        })
    for state in ("REVOKED", "RETIRED"):
        cases.append({
            "id": f"verification-refresh-older-active-worker-{state}",
            "description": "An older ACTIVE status worker cannot restore cache after confirmed inactivity",
            "spec_ref": "sdk-design/01-core-identity-manager.md §Verification Failure Precedence",
            "tags": ["required", "security", "cache"], "op": "verification_precedence",
            "input": {"identity": "http-410", "status": state, "first": "identity",
                      "operation": "refresh", "stop": None, "olderWorker": True},
            "expect": {"ok": False, "error": "VerificationError", "code": "StatusNotActive",
                       "transient": False, "agentState": state, "httpStatus": None,
                       "statusFetched": True, "cachedActive": False},
            "sdk": {"py": {"expect": {"syncMatchesAsync": True, "syncCachedActive": False}}},
        })
    return {"suite": "verification-precedence", "path": "harness/verification_vectors.py", "cases": cases}
