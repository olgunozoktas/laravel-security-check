# Two backlog items for verified false findings: session-fixation on Auth::login()/attempt() (#33) and the Livewire sort rule of dynamic-sql-identifiers outside Livewire components (#34)

Date: 2026-12-04 03:08 +0300. Agent: claude.

- **What changed:** two P2 backlog files in `docs/backlog/` (group "Code checks", milestone "P2 — Code checks"). `P2-2026-12-04-000622-session-fixation-login-false-finding.md` ([#33](https://github.com/olgunozoktas/laravel-security-check/issues/33)): `SessionGuard::login()` already regenerates the session, so the login half of `session-fixation` reports safe code. `P2-2026-12-04-000622-livewire-sort-rule-outside-livewire.md` ([#34](https://github.com/olgunozoktas/laravel-security-check/issues/34)): the `LIVEWIRE_SORT` rule of `dynamic-sql-identifiers` runs on classes that are not Livewire components.
- **The command:** `backlog-sweep --ready` shows both items; build one with `/backlog-ship docs/backlog/<file>.md`.
- **When to run it:** after the owner gives `go` on the issue (both items carry the tag `security`).
- **What it must never do:** never start an item before the owner's `go`; never name an application where a case was seen (public repository).
