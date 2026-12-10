# Known CLI and Quick Starts

The Known distribution owns the product commands proposed in
[#52](https://github.com/Identity-Digital/known-foundry/issues/52), originally
`dnsid create <name>` and `dnsid retire <name>`. These are not requirements for
the open-source DNSid CLI. The executable name or explicit plugin mechanism
must be settled before release; installation must not replace the DNSid binary.
The create command uses the same [configuration](03-configuration.md)
and [store](04-storage-and-recovery.md), calls `Create` then `Active`, and succeeds only after public readiness.
JSON output goes to stdout; progress and warnings go to stderr. On timeout or error,
it reports the known ID, domain, and how to resume. Rerunning resumes.

Retire finds the identity in the local store, asks the operator to type the name
(the E8 confirmation; a CLI prompt, not a request member), and then calls the
existing retire endpoint. It reports
"pending" until it observes public convergence. Without local state it returns a
typed error; lookup by name needs a server endpoint that E2 has not defined.
A product rotation command belongs to E7 and uses the existing core coordinator.

The `init` refactor ([#2600](https://github.com/Identity-Digital/dnsid/issues/2600),
[#2651](https://github.com/Identity-Digital/dnsid/issues/2651)) can reuse public key and
publication helpers; neither CLI imports the other's internal implementation. Quick starts ([#53](https://github.com/Identity-Digital/known-foundry/issues/53))
use `create` then `active`, show the local-key warning or a KMS configuration, and
never describe registry `READY` as `ACTIVE`.


## SDK Examples

Bindings use native spelling and cancellation conventions. The minimum workflow is:

```text
identity = KnownFoundry(config, dependencies).Create("billing-agent")
identity.Active()
manager = identity.IdentityManager()
// Use the existing DNSid JWT, HTTP-signature, or Web Bot Auth helper with manager.
```

Provision the operational key explicitly before this flow. The configured facade
may offer `Create(name)` as specified in [Foundry](01-foundry.md#public-workflow).
Show both environment loading and explicit merged configuration without an
implicit environment reread. Examples must identify proposed API names as such
until the binding is released.

Verifier quick starts import only [Known Verify](02-verifier.md). Show strict
mode first. An optional-mode example must branch on `outcome.status` and label
`UNREGISTERED` as unauthenticated access. A domain lookup alone does not
authenticate an HTTP caller; use `VerifyHTTPRequest` for request possession.
