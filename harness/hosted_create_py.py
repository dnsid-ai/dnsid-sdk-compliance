"""Run the Python configured dnsid.foundry.create facade once; print the outcome."""

import json
import sys

from dnsid.foundry import FoundryError, create


def main() -> None:
    try:
        identity = create(sys.argv[1])
    except FoundryError as error:
        out = {"ok": False, "error": {
            "category": error.category, "resumable": error.resumable,
            "httpStatus": error.status_code or 0, "identityId": error.identity_id or "",
            "domain": error.domain or "", "registryStatus": error.registry_status or "",
            "message": str(error),
        }}
    except Exception as error:  # noqa: BLE001 - a non-Foundry error is itself a parity fact.
        out = {"ok": False, "error": {"category": type(error).__name__, "message": str(error)}}
    else:
        with identity:
            out = {"ok": True, "domain": identity.domain,
                   "registryStatus": identity.registry_status or "", "state": identity.state or ""}
    print(json.dumps(out))


if __name__ == "__main__":
    main()
