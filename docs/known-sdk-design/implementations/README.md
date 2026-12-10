# Known SDK Implementation Planning

These trackers record extraction work separately from
[DNSid SDK coverage](../../sdk-design/implementations/README.md). No external Known
release or newly reviewed SDK implementation is claimed by this documentation
split. Package names and dependency versions remain
[open decisions](../08-open-questions.md#distribution-and-extraction).

| Binding | Plan and historical evidence |
|---|---|
| Go | [go.md](go.md) |
| TypeScript | [typescript.md](typescript.md) |
| Python | [python.md](python.md) |

## Evidence Rules

The Foundry rows were moved from the pre-split DNSid trackers with their original
SDK/design commits. Treat their statuses and line citations as historical.
The new package boundary, config ownership, and release requirements are not
implemented merely because a former source module had a passing test.
Companion verifier PRs are draft implementation sources, not merged or released
coverage claims. New package paths must not be inferred from the former paths.

For a new review, record the Known revision and package version, exact DNSid
dependency versions/commits, design commit, supported server revision, platforms,
and actual native/artifact/hosted commands and results. Cite concrete source
paths and line numbers. Use `TBD`, `Implemented`, `Partial`, `Missing`, or
`Not applicable`; distinguish native mocks from hosted server evidence. Do not
advance an old baseline or relabel a draft PR as merged without reviewing it.

Review the [integration prerequisites](../09-sdk-integration.md) and
[product acceptance suite](../conformance/README.md), including every verifier
group, runtime checks, and state continuity. Core compliance reports are not
Known product evidence. The Known test and release pipeline must stand on its
own and may consume public DNSid artifacts without modifying the core harness.
