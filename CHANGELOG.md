# Changelog

All notable changes to `olgunozoktas/laravel-security-check` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.5] - 2026-12-17

### Fixed
- `webhook-signature`: authenticated outbound webhook management routes (`auth`, `auth:*`, or `Illuminate\Auth\Middleware\Authenticate` middleware) are no longer flagged as missing inbound webhook signature verification. Public unauthenticated inbound webhook routes (including `web`-only routes without `auth`) remain High findings.

## [0.4.4] - 2026-12-06

### Changed
- `--profile` gives the number of file reads and views built on the `(file reads)` and `(tokenizer)` lines, and the 3 checks that asked first for the most of them (`(file lists)` is the work of `applies()`). A check that asks first for many views is the check to give a cheaper gate. `--format=json` gets the counts in a new `shared_files` key; `shared_ms` does not change. The findings and the scan time do not change.

## [0.4.3] - 2026-12-06

### Changed
- `--profile` prints the shared work as three lines of its own: `(file lists)`, `(file reads)` and `(tokenizer)` (the PHP tokenizer pass, the Blade and JS comment masks, the taint map). Before, the first check that asked for a file got the time to list, read and tokenize it, so the top check of a profile could be one that costs almost nothing (one check went from about 230 ms to about 25 ms on a 3,880-file app). `--format=json` gets the same values in `shared_ms` (`lists`, `reads`, `tokenizer`). The findings and the scan time do not change.
- The zip that Composer installs no longer holds `tests/`, `docs/backlog/`, `docs/changes/`, `.github/`, `phpunit.xml` and the agent files (`.gitattributes` `export-ignore`): 345 KB to about 243 KB. A git clone still has every file. The test samples (fake secrets, `eval(` calls) no longer reach an app's `vendor/` folder, where secret and malware scanners can report them.

### Security
- `--diff` refuses a ref that starts with `-` and exits 2. Before, a ref such as `--output=<file>` went to `git diff` as an option (CWE-88), and git wrote the file list to that path.

### Fixed
- `--format=json`, `--format=sarif`, `--generate-baseline` and `--cache` no longer write an empty file when a finding holds a byte that is not UTF-8 (a message, a file name, or the code line of an app's own check in a Latin-1 file). The byte becomes U+FFFD.

## [0.4.2] - 2026-12-05

### Added
- **1 new security check (104 -> 105 checks total)**: `missing-authorization` (code, CWE-639, Medium; Low when the app has no `register` route): a `PUT`, `PATCH` or `DELETE` route behind `auth` with a model in its URI whose route, controller, action, form request and model check no authorization (an insecure direct object reference). The action's `$this->` helpers count, two levels deep.
- `npm-audit` audits apps that use pnpm, Yarn or Bun: the lockfile chooses `pnpm audit --prod`, `yarn audit --groups dependencies` (Yarn 1), `yarn npm audit --environment production` (Yarn 2+) or `bun audit --production`. Before, only `package-lock.json` started an audit, and an app with another lockfile got no JavaScript advisory check and no Info line. A package with several advisories gives one finding with the highest severity. Each audit (npm too) runs in a new folder that holds only the lockfile and the dependency fields of `package.json`, so no setting of the scanned repository (`.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.yarn/`, `.pnpmfile.cjs`, `bunfig.toml`, `.corepack.env`) can start its own code or send the audit to another registry. The folder is in the user's cache folder (`$XDG_CACHE_HOME`, else `~/.cache/laravel-security-check`), or in the temp folder when only the user can write it (macOS): never below a folder that a group or another user can write, because Yarn and pnpm read settings from the parent folders. npm and pnpm take the folder as the project root (`npm_config_workspaces=false`, `NPM_CONFIG_WORKSPACE_DIR`). The check removes the folder after the audit. A lockfile that is a symbolic link, not a regular file or larger than 50 MB is not copied, and the check gives an Info finding in place of the audit. A `packageManager` that is not a registry version (a URL, a path) gives an Info finding in place of the audit.

### Changed
- Internal: `src/SourceFiles.php` (597 lines) is split into three classes. `SourceViews` caches the views of one file (raw, PHP code, taint, Blade, JS, comments) with the one-pass tokenizer cache; `SourceGrep` greps files; `SourceFiles` keeps the file list of a scan and each public method, and calls the other two (Facade). No check changes, and the findings of a scan do not change.
- Development: Pest 5 is allowed (`pestphp/pest: ^4.0|^5.0`). PHP 8.4 with Laravel 13 now tests on Pest 5 and PHPUnit 13; PHP 8.3 and Laravel 12 keep Pest 4, because Pest 5 needs PHP 8.4 and Symfony 8. The package's own requirements do not change.

### Fixed
- `session-fixation`: `Auth::login()`, `Auth::attempt()` and `Auth::loginUsingId()` without `session()->regenerate()` are no longer a Medium finding: Laravel's session guard regenerates the session at login (`SessionGuard::updateSession()`). In `--strict` mode they give a Low defense-in-depth hint, also for a form request that logs in. `Auth::logout()` without `session()->invalidate()` stays Medium.
- `dynamic-sql-identifiers`: the Livewire sort rule (`orderBy($this->sortField)`) reports only a property that the browser can set: in a Livewire component, a trait or a class that extends a `*Component` class, and only when the property is public, not `readonly` and not `#[Locked]`. A service class (`final readonly class PostQuery`) is no longer reported. A property declared in another file is still reported.
- `weak-cryptography`: `rand()` for a version nonce (`versionNonce`, `version_nonce`) is no longer a weak secret: it only orders edits. Every other nonce (`$nonce`, `cspNonce`, `oauthNonce`) is still High.
- `sensitive-endpoint-throttle`: reads the route closure. A closure that only aborts (`fn () => abort(404)`, `abort_if(true, 403)`) or that calls `RateLimiter` needs no `throttle` middleware. A closure that aborts only on a condition is still reported.
- `csrf-exceptions` reads Laravel 13's `preventRequestForgery()` (the new name of `validateCsrfTokens()`), with the list named (`except: [...]`, also after `originOnly:`) or positional. A Laravel 13 application that excluded a URI with the new name got no finding.
- `auth-config`: the bcrypt rounds rule skips the `testing` environment, where Laravel's `phpunit.xml` sets `BCRYPT_ROUNDS=4`.

## [0.4.1] - 2026-12-04

### Added
- **A Laravel Boost agent skill** (`resources/boost/skills/laravel-security-check/SKILL.md`): when to run `security:check`, the triage loop, inline ignores, baselines, `--diff`, CI output, config keys and the app's own checks. `tests/BoostSkillTest.php` keeps each option, config key, count and the example check of the skill true.

### Fixed
- README and `composer.json` named old counts: `--strict` elevates 17 checks (not 16), and the package has 104 checks (not 100).

## [0.4.0] - 2026-12-04

### Added
- **4 new security checks (100 -> 104 checks total)**:
  - `weak-password-rules` (code, CWE-521): a new-password rule that accepts fewer than 8 characters (`min:6`, `between:4,64`, `Password::min(6)`, `new Password(6)`, a Livewire `#[Validate]` on `$password`).
  - `unsafe-markdown` (code, CWE-79): `Str::markdown()`, `Str::inlineMarkdown()`, `str($x)->markdown()` or a CommonMark converter without `'html_input' => 'strip'` and `'allow_unsafe_links' => false`. High when the text comes from the request.
  - `regex-injection` (code, CWE-1333): a `preg_*()` or `Str::match()` pattern that holds request data without `preg_quote()`.
  - `trusted-hosts` (config, CWE-640, Low; Medium in `--strict`): password reset routes without `trustHosts()`, the `TrustHosts` middleware, `URL::forceRootUrl()` or `ResetPassword::createUrlUsing()`.
- `public-files` reports `public/hot` in production (Medium): `@vite` then loads every script from the Vite dev server.

### Improved
- **About 2.6x faster cold scans, with the same findings** (a 3,097-file app: 3.6 s to 1.4 s, median of 3 runs):
  - One `token_get_all()` pass per PHP file gives the comment-stripped view, the comment-and-string-stripped view and the backtick shell lines (`SourceMasker::scanPhp()`). It copies runs of the source and splices only at comments and strings.
  - `SourceTree` walks each root folder once per run; `app/Providers` after `app` comes from the `app` walk.
  - `Runner` turns the PCRE JIT on for the scan when the PHP build supports it and the ini turns it off, and puts the old value back after the scan.
  - The JS lexer (now `JsLexer`) copies runs without a special character in one step.
  - `command-injection` skips a file whose only backticks are in comments or strings; `weak-cryptography` checks each rule only when its own pattern is in the file.

### Fixed
- **`--diff` / `--staged` scans gave false findings in checks that look for a protection anywhere in the app.** These checks read only the changed files, so a protection in an unchanged file did not count. A pull request that changed `routes/` got "POST /login has no rate limit" when the limiter was in an unchanged `LoginRequest`. The checks now read the whole app for the protection: `login-throttle`, `security-headers` (its CSP findings stay on the changed files), `eloquent-strict-mode`, `livewire-update-throttle`, the persistent middleware list of `middleware-not-repeated`, and the detection of tenancy (`multi-tenancy-bypass`) and of a Filament panel (`filament-admin-access`). Full scans give the same findings as before (5 Laravel applications).
- A `--diff` / `--staged` scan with a baseline counted each entry in a file that it did not read as stale. Now only an entry in a scanned file can be stale.
- A `--diff` / `--staged` scan with 0 changed files now says on stderr that nothing was scanned, so the empty report does not look like a pass. The exit code stays 0, and JSON and SARIF output stay valid.
- `--cache` reused findings after a package upgrade or an edit of an app's own check. The cache key now holds a content hash of the package's checks and of `checks_path`.
- **Wrong or missed findings in 16 existing checks and the taint tracker** (on 5 Laravel applications: 318 false findings fewer, 2 real findings more):
  - `unsafe-deserialization` accepts an explicit `allowed_classes` list, reads options on the next lines, and reads only the call's own statement.
  - `path-traversal` ignores an upload's temporary path (`$request->file('f')->getRealPath()`); its client file name (`getClientOriginalName()`, also after `?->` or `[0]`) stays a source.
  - Taint: a URL that only the app's router builds (`$url = route('x', $input);`) is not tainted; `route('x').$input` stays tainted.
  - `unescaped-blade` skips plain-text mail views in a mail folder and output that no user controls.
  - `blade-in-alpine-expression` no longer skips `{{ $user->name }}` (the `->` hid it), and accepts numbers, class constants and ternaries of string literals.
  - `session-fixation` checks a login form request against the controller or action that type-hints it, and accepts `flush()` + `regenerate()` on logout.
  - `sensitive-columns-exposure` reports `role`/`permission`/`admin` in `$fillable` only on account and membership models.
  - `weak-cryptography` and `js-weak-random` match secret names by whole word parts (`SecretName`): `$shipping` is no longer a "pin", `$footprint` no longer an "otp".
  - `app-key` wants the key length of `app.cipher` (16 bytes for AES-128, 32 for AES-256); its `--explain` text says so too.
  - `forms-without-csrf` reads a `<form>` tag over several lines and the whole form, not 30 lines.
  - `broadcast-channels`, `horizon-telescope-auth` and `weak-authorization` read an arrow function with a return type (`fn (User $u): bool => true`).
  - `debug-leftovers` skips a method definition named `dump()` or `dd()`.
  - `login-throttle` counts a `RateLimiter` call only in login code.
  - `unscoped-cache-key` reads `Cache::flexible()`, `Cache::store(...)->remember()`, `Cache::tags(...)->remember()`, and `$request->user()` alone (a word boundary before `$` never matched).

## [0.3.0] - 2026-12-03

### Added
- **10 new security checks (90 -> 100 checks total)**:
  - `code`: `filament-admin-access`, `horizon-telescope-auth`, `octane-state-leak`, `sensitive-endpoint-throttle`, `env-auth-bypass`.
  - `config`: `graphql-security`, `oauth-sanctum-wildcard`.
  - `database`: `multi-tenancy-bypass`, `backup-storage-security`.
  - `frontend`: `js-prototype-pollution`.
- **CWE & OWASP Top 10 (2021) metadata** (`SecurityStandards`) for every built-in check, exported in SARIF 2.1.0 (`helpUri`, `properties.tags`, `properties.security-severity`), JSON, Markdown, JUnit XML, and `--list`.
- **New CLI options**:
  - `--explain=<check>` prints the check summary, CWE link, OWASP category, vulnerable example, and safe fix.
  - `--profile` prints cumulative check timings (top 15 slowest checks) and `ResultCache` hit/miss counts.
- **New output formats**:
  - `--format=markdown` (`MarkdownFormatter`) for pull-request comment tables.
  - `--format=junit` (`JunitFormatter`) for GitLab CI, Jenkins, CircleCI, and Azure DevOps test panels.
- **Documentation & repository standards**:
  - Complete `/docs` guides (`strict-and-baselines.md`, `ci-integration.md`, `taint-and-architecture.md`, `writing-checks.md`).
  - `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `composer.json` `homepage` / `support` metadata.

### Improved
- **Full Visitor & `--cache` coverage**: converted `SecretsInCode` (via `PostFileCheck`), `DestructiveMigrations`, `FrontendEnvLeak`, `InertiaSharedPropsLeak`, and all 10 single-file Livewire checks (`LivewireFileCheck`) into `FileCheck` visitors so unchanged files are served directly from `ResultCache`.
- **False-positive calibrations**:
  - `command-injection` and `variable-overwrite` ignore PHP method declarations (`function system()`, `function extract()`) and prior-line `escapeshellarg()` command builders.
  - `env-outside-config` ignores Blade's `@env(...)` directive.
  - `webhook-signature` recognizes `::verifies($request)` / `verifySignature()` helper calls.
  - `TaintTracker` clears taint on ternary string-literal allow-lists, inline `preg_match()` guards, and typed FormRequest helper methods.

## [0.2.0] - 2026-12-03

### Added
- **59 new security checks (31 -> 90 checks total)** spanning `config`, `database`, `code`, `livewire`, `alpine`, `frontend` (JS/TS, React, Vue, Svelte, Inertia), and `dependencies` (`composer audit`, `npm audit`, lockfiles).
- **Strict mode, baselines & diff scanning**: `--strict`, `--generate-baseline=<file>`, `--baseline=<file>`, `--diff=<ref>`, `--staged`, expiring `security-check:ignore-until(YYYY-MM-DD)` directives, and `--strict` reason enforcement on inline ignores.
- **1-hop intra-method taint tracking** (`TaintTracker`) with allow-list and sanitizer clearing across SQL, SSRF, open redirect, path traversal, command injection, and code execution checks.
- **Single-pass Visitor engine** (`FileCheck`, `BaseFileCheck`, `CheckRegistry`) with bounded 16 MB string caches and SHA-1 per-file `ResultCache` (`--cache`).
- **Comment & string-literal masking** (`SourceMasker`) and comment-only inline suppression handling (`IgnoreFilter`), closing #7 and #8.
- **CI formatters**: `--format=sarif` (SARIF 2.1.0), `--format=github` (GitHub Actions annotations), `--format=json`, and `--format=text`.
- **CI test matrix** across PHP 8.3 & 8.4 and Laravel 12 & 13.

## [0.1.1] - 2026-11-06

### Fixed
- Calibration fixes for initial Livewire, Alpine, and Blade checks.

## [0.1.0] - 2026-11-05

### Added
- Initial release with 31 checks across `config`, `code`, `livewire`, `alpine`, and `dependencies`, plus `php artisan security:check` and standalone `bin/security-check`.
