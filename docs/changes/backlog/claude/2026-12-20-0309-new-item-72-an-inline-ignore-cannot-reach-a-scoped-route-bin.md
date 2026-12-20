# New item #72: an inline ignore cannot reach a scoped-route-bindings finding

Date: 2026-12-20 03:09 +0300. Agent: claude.

- **What changed:** a new backlog idea, [`docs/backlog/P3-2026-12-20-000825-idea-inline-ignore-for-scoped-route-bindings.md`](../../../backlog/P3-2026-12-20-000825-idea-inline-ignore-for-scoped-route-bindings.md) ([#72](https://github.com/olgunozoktas/laravel-security-check/issues/72)): the finding has no real file or line, so no inline ignore reaches it.
- **The command:** none: the item changes no code. Its file in `docs/backlog/` says how to work on it, after the maintainer's `go`.
- **When to run it:** before an agent picks the next backlog item.
- **What it must never do:** the item changes no code; the fix must never hide the finding of a route that has no ignore comment.
