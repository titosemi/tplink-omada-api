# WireGuard implementation plan

Goal: implement the approved WireGuard scope in specs/wireguard/spec.md.
Architecture: typed values/builders, asynchronous controller operations, and an argparse command group following current VLAN/group conventions.

1. Discover and record installed controller interface/peer endpoints, schemas, capabilities and status/export behavior using read-only requests and downloaded UI source.
2. Add tests for read models, keys/address validation, sanitized output and complete inventory reads; implement the matching models and list/show/status commands.
3. Add failing lifecycle tests for interface and peer creation/editing/deletion, preview/apply, drift, read-back and uncertain failures; implement only confirmed controller contracts.
4. Add client configuration export tests and implementation, documenting private-key availability and endpoint/routing choices.
5. Run the full suite, lint, CLI smoke checks and independent review. Resolve important findings and merge into integration after verification.

Review focus: controller version differences; duplicate keys or tunnel IPs; wrong-parent peer edits; secrets in errors/previews; successful acknowledgement without confirmed state.

Verification: contract inspected from installed 5.15.8.12 UI; live interface/peer/status CLI reads succeeded with empty inventories. Full suite and lint pass on Python 3.14; full suite also passes on Python 3.13 with aiohttp 3.12.2 and cryptography 44.0.3. Build succeeds. Independent reviewer confirmed ignored-clear verification and transport redispatch fixes.

Decisions: client key generation/export is local; installed interface/peer model is supported without guessing newer separate server/client APIs. Live mutations and forwarding tests remain outside this run. ACL integration was reviewed separately and passed 875 combined tests.

Follow-up: observed controller/gateway mismatch; add independent gateway routing diagnostics and refuse writes against an empty controller interface inventory when live WireGuard interfaces remain. Reproduce the live shape offline before implementing the guard. Do not infer that clients were deleted or reconstruct configuration from route addresses alone.
