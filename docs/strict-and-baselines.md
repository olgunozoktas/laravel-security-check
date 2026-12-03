# Strict Mode, Baselines & Expiring Ignores

This guide covers how to enforce strict security gates on new code while adopting `laravel-security-check` incrementally in existing applications.

---

## 1. Strict Mode (`--strict`)

Run:

```bash
php artisan security:check --strict
```

`--strict` makes three changes:

### A. Elevates 17 defense-in-depth checks from `low` to `medium`

With the default `--fail-on=medium`, these defense-in-depth findings fail CI when `--strict` is active:

- `auth-config`
- `database-config-hardening`
- `dependency-lockfiles`
- `file-upload-config`
- `graphql-security`
- `insecure-iframe`
- `mass-assignment`
- `post-message-origin`
- `security-headers`
- `sensitive-columns-exposure`
- `sensitive-endpoint-throttle`
- `subresource-integrity`
- `trusted-hosts`
- `trusted-proxies`
- `unsafe-target-blank`
- `unvalidated-uploads`
- `url-binding`

### B. Enables strict-only checks

- `eloquent-strict-mode`: verifies `Model::shouldBeStrict()` / `preventSilentlyDiscardingAttributes()` and `Relation::enforceMorphMap()` in `app/Providers/`.
- `livewire-update-throttle`: verifies the Livewire update endpoint carries `throttle` middleware.
- `security-headers`: runs the missing HTTP security headers check even outside `APP_ENV=production`.
- `graphql-security` & `backup-storage-security`: enforces introspection disabling and backup archive encryption even outside `APP_ENV=production`.

### C. Requires reasons on inline ignores

Under `--strict`, an inline directive without an explanation:

```php
// security-check:ignore[raw-sql]
```

emits a `medium` finding (`inline-ignore-reason`). Always document why the line is safe:

```php
// security-check:ignore[raw-sql] $column is constrained by match() above
```

---

## 2. Baseline Workflow (`--generate-baseline` & `--baseline`)

Legacy applications often have dozens of pre-existing findings that cannot all be fixed in one pull request. A baseline snapshots accepted debt so CI fails **only on newly introduced findings**.

### Generate the baseline

```bash
php artisan security:check --strict --offline --generate-baseline=security-baseline.json
git add security-baseline.json
git commit -m "chore: add initial security-check baseline"
```

### Enforce the baseline in CI

```bash
php artisan security:check --strict --offline --baseline=security-baseline.json
```

### How fingerprinting works

- Each entry hashes `check|file|normalized_snippet` with SHA-256.
- **Line numbers are excluded**, so inserting or deleting lines above an existing finding does not break the baseline.
- Identical findings repeated on multiple lines of the same file are tracked by `count`.
- When you fix a baselined finding, the report surfaces `stale_baseline` (in text, JSON, and Markdown outputs) so you can regenerate and shrink the baseline over time. A `--diff` / `--staged` scan counts only the entries of the files that it read, so use a full scan to find every stale entry.

---

## 3. Expiring Inline Ignores (`ignore-until`)

When suppressing a finding temporarily during a migration or refactor, attach an expiration date (`YYYY-MM-DD`):

```php
// security-check:ignore-until(2027-03-01)[mass-assignment] migrating legacy model to $fillable
protected $guarded = [];
```

- **Before the date**: the finding is suppressed and counted under `suppressed`.
- **On or after the date**: suppression stops automatically, the original finding reappears, and an `inline-ignore-expired` (`medium`) finding is emitted so stale exceptions never linger silently.

Inline directives work in PHP (`//`, `/* */`, `#`), Blade (`{{-- --}}`), and JS/TS/JSX/TSX/Vue/Svelte (`//`, `/* */`, `<!-- -->`) comments. Markers written inside string literals are never honoured.
