# Changes

Each change to the package has one dated file: `docs/changes/<area>/<agent>/<YYYY-MM-DD>-<HHMM>-<slug>.md`. An agent
file (`AGENTS.md`, `CLAUDE.md`, …) never holds a change.

- `<area>`: the part that changed: `back-end`, `docs`, `backlog`, `agent-files`, or a feature.
- `<agent>`: the agent that made the change: `claude`, `codex`, `grok`, `gemini` or `cursor`.
- Each file says what changed, the exact command to run, when to run it, and what it must never do.
