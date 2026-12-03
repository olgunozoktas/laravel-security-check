# Documentation

Complete guides for `olgunozoktas/laravel-security-check`.

| Guide | What it covers |
| --- | --- |
| [`strict-and-baselines.md`](strict-and-baselines.md) | `--strict` mode (elevated checks, strict-only checks, ignore reasons), baseline workflow (`--generate-baseline` / `--baseline`), stale entries, and expiring `ignore-until(YYYY-MM-DD)` directives |
| [`ci-integration.md`](ci-integration.md) | GitHub Actions SARIF 2.1.0 Code Scanning, PR diff annotations, Markdown PR comments, JUnit XML (GitLab CI / Jenkins / CircleCI), and Git pre-commit hooks (`--staged`) |
| [`taint-and-architecture.md`](taint-and-architecture.md) | 1-hop intra-method taint tracking (sources, sanitizers, covered sinks), Visitor + `ResultCache` architecture, design patterns, and measured benchmarks |
| [`writing-checks.md`](writing-checks.md) | Creating custom app checks in `app/SecurityChecks/` with `BaseFileCheck`, `SourceMasker`, `TaintTracker`, `SecurityStandards`, and Pest tests |
