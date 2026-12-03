# Contributing

Contributions are welcome — especially new high-signal security checks, false-positive calibrations, and framework support updates.

## Setup

```bash
git clone https://github.com/olgunozoktas/laravel-security-check.git
cd laravel-security-check
composer install
vendor/bin/pest
```

## Guidelines for New Checks

1. **One check per file** under `src/Checks/<Group>/<CheckName>.php`.
2. **Use `BaseFileCheck` (or `FileCheck`)** whenever the check inspects source files. This automatically integrates with the single-pass Visitor loop, `--cache`, `--diff`, and `--staged`.
3. **Always mask comments and string literals** via `$context->files->phpLines()`, `phpCodeLines()`, `bladeLines()`, or `jsLines()`. Never run regexes directly on raw files without a fast pre-check followed by masked analysis.
4. **Read-only guarantee**: a check must never modify files, mutate application state, or execute untrusted application code.
5. **Add CWE & OWASP metadata** in `src/SecurityStandards.php` (`CommandTest` enforces 100% parity between discovered checks, `SecurityStandards`, and `README.md`).
6. **Document the check** in `README.md` under **The checks**.
7. **Write positive and negative Pest tests**: every check must prove both that it catches the vulnerable pattern and that it stays silent on the safe/sanitized equivalent.

See [`docs/writing-checks.md`](docs/writing-checks.md) for a complete walkthrough and template.
