# Three backlog items for verified false findings: weak-cryptography on a version nonce (#38), sensitive-endpoint-throttle on route closures (#37), auth-config bcrypt rounds in the testing environment (#36)

Date: 2026-12-04 03:21 +0300. Agent: claude.

- **What changed:** three P2 backlog files in `docs/backlog/` (group "Code checks", milestone "P2 — Code checks"): `P2-2026-12-04-001847-weak-random-version-nonce-false-finding.md` ([#38](https://github.com/olgunozoktas/laravel-security-check/issues/38)), `P2-2026-12-04-001847-throttle-check-reads-route-closures.md` ([#37](https://github.com/olgunozoktas/laravel-security-check/issues/37)), `P2-2026-12-04-001847-bcrypt-rounds-in-testing-env.md` ([#36](https://github.com/olgunozoktas/laravel-security-check/issues/36)). The Need line of [#33](https://github.com/olgunozoktas/laravel-security-check/issues/33) names a second case of the same shape.
- **The command:** `backlog-sweep --ready` shows the items; build one with `/backlog-ship docs/backlog/<file>.md`.
- **When to run it:** after the owner gives `go` on the issue (each item carries the tag `security`).
- **What it must never do:** never start an item before the owner's `go`; never name an application where a case was seen (public repository).
