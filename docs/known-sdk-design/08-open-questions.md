# Known SDK Open Questions

This document tracks product and extraction decisions. DNSid protocol questions
remain owned by the [DNSid SDK design](../sdk-design/08-open-questions.md).

## Known Foundry Create

Design: [Foundry](01-foundry.md). Server assumptions and gates:
[server requirements](07-server-requirements.md).

| Decision | Owner |
|---|---|
| Name reuse, replacement intent, failed-provisioning recovery (see the [proposal](07-server-requirements.md#proposal-name-reuse-and-failed-provisioning)) | E2 #45–#47 |
| Confirm that create after rotation with the current key (no local state) returns the existing identity, as PR #3304 does; superseded-key lookup | E2 #47 |
| E2 confirmation of the SR-5 `domain` member on replay; compatibility negotiation | E2 #47 / E5 |
| Whether the Live proof challenge stays | E2 #46 |
| After `TLOG_INVALID_ENTRY` for an ISSUANCE: whether it can be transient, and whether the same issuance key may prepare again (SR-6 versus the reclaim rule in [11](../sdk-design/11-c2sp-tlog-binding.md#submission-and-idempotency)) | E2 #46 |
| Final error codes, including `NAME_IN_USE` and the refusal of a new key on a REVOKED or RETIRED name (status, code, and whether it carries the ID, domain, and status) | E2 / E4 |
| Replica key convergence on an empty key store (known-foundry #62) and how it relates to explicit KMS-first creation (dnsid-sdk-compliance #57). Until decided, Foundry `Create` provisions no keys. | E6 |
| Foundry-specific routing selector, if needed | Product / E2 |

## Known Verifier

The initial release includes both methods under [02](02-verifier.md).
The permanent registration URL and strict default are fixed by that contract.

| Decision | Owner |
|---|---|
| Operational ownership of the HTTP 302 redirect and live onboarding destination | Platform / Edge |
| Hosted verifier `POST /api/v1/verify` response shape for `UNREGISTERED` and `registration_url`, if offered | Platform |

## Distribution and Extraction

| Decision | Owner |
|---|---|
| Known repository, package names, initial versions, and supported DNSid dependency ranges | SDK maintainers |
| Confirmed missing public exports or document-loader entry points per binding; release versions containing them | DNSid SDK maintainers |
| CLI executable name or explicit plugin packaging without replacing the open-source binary | Product / CLI |

These choices block publishing affected packages. They do not permit private
imports, copied protocol verification, new core product fields, or disabling
recovery/security checks. See [SDK integration](09-sdk-integration.md).
