# Backlog item for a false path-traversal finding on a same-class containment helper (#64)

Date: 2026-12-10 09:27 +0300. Agent: claude.

- **What changed:** one P2 backlog file in `docs/backlog/` (group "Code checks", milestone "P2 — Code checks"): `P2-2026-12-10-062623-path-traversal-containment-helper.md` ([#64](https://github.com/olgunozoktas/laravel-security-check/issues/64)). `path-traversal` reports a High finding when the path comes from a private helper of the same class that returns only a `realpath()` result inside a base directory, or `null`.
- **The command:** `backlog-sweep --ready` shows the item; build it with `/backlog-ship docs/backlog/P2-2026-12-10-062623-path-traversal-containment-helper.md`.
- **When to run it:** after the owner gives `go` on the issue (the item carries the tag `security`).
- **What it must never do:** never start the item before the owner's `go`; never change `TaintTracker::SANITIZER` for this fix (other checks share it); never name an application where a case was seen (public repository).
