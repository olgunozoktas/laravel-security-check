# CI/CD & Pre-Commit Integration

`laravel-security-check` ships with six output formats (`text`, `json`, `sarif`, `github`, `markdown`, `junit`) plus `--diff`, `--staged`, `--baseline`, `--cache`, and `--profile` so it fits into any pipeline.

---

## 1. GitHub Actions: SARIF 2.1.0 Code Scanning

Every finding is tagged with its official **CWE ID**, **OWASP Top 10 (2021)** category, and GitHub `security-severity` score (`8.5` high, `5.5` medium, `3.0` low, `1.0` info).

```yaml
name: Security Check

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'

      - run: composer install --no-interaction --prefer-dist

      - name: Run Laravel Security Check (SARIF)
        run: php artisan security:check --strict --offline --format=sarif > security.sarif
        continue-on-error: true

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: security.sarif
```

---

## 2. GitHub Actions: Fast PR Diff Gate (`--diff` + `--format=github`)

Scan only the files changed in a pull request and annotate the PR diff inline in milliseconds:

```yaml
- name: Security check on changed files
  run: php artisan security:check --strict --offline --diff=origin/${{ github.base_ref }} --format=github
```

Non-file checks (routes, config, dependencies, Livewire config) automatically skip via `BaseCheck::appliesToDiff()` when none of their watched paths changed in the diff. A check that looks for a protection anywhere in the app (a login rate limiter, security headers, a throttled Livewire route) still reads the unchanged files for that protection, so a diff scan gives no false "missing" finding.

With `--baseline`, a diff scan counts an entry as stale only when it read the entry's file. Read the stale count of a full scan to shrink the baseline. A diff with 0 changed files prints "0 files changed, so nothing was scanned" on stderr: check the ref and the checked-out branch.

---

## 3. GitHub Actions: Markdown PR Summary Comment (`--format=markdown`)

```yaml
- name: Generate Markdown security report
  run: php artisan security:check --strict --offline --diff=origin/${{ github.base_ref }} --format=markdown > security-report.md
  continue-on-error: true
```

Post `security-report.md` on the pull request with `marocchino/sticky-pull-request-comment` or `gh pr comment`.

---

## 4. GitLab CI / Jenkins / CircleCI: JUnit XML (`--format=junit`)

```yaml
security_check:
  image: php:8.4-cli
  script:
    - composer install --no-interaction --prefer-dist
    - php artisan security:check --strict --offline --format=junit > security-junit.xml
  artifacts:
    when: always
    reports:
      junit: security-junit.xml
```

---

## 5. Local Git Pre-Commit Hook (`--staged`)

Add to `.git/hooks/pre-commit` (or Husky / Lefthook):

```bash
#!/usr/bin/env bash
set -e
php artisan security:check --staged --offline --fail-on=high
```

Only staged files are scanned, typically finishing in `< 50 ms`.

---

## 6. Persistent CI Cache & Profiling (`--cache` + `--profile`)

Cache `storage/framework/cache/security-check.json` between CI runs with `actions/cache`:

```bash
php artisan security:check --strict --offline --cache --profile
```

When `--format` is `json`, `sarif`, or `junit`, `--profile` writes timing and cache hit/miss stats to `STDERR` so `STDOUT` stays valid machine output. The profile prints the shared work (`(file lists)`, `(file reads)`, `(tokenizer)`) as its own lines, and each check line holds only the work of that check; the JSON report has the same values in `shared_ms`. The `(file reads)` and `(tokenizer)` lines also give the number of file reads and views built, and the 3 checks that asked first for the most of them; the JSON report has them in `shared_files`.
