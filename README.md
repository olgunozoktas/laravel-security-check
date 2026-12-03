# laravel-security-check

Fast, zero-AI static & runtime security checks for **Laravel, PHP, Database, Livewire, Alpine, Inertia, JavaScript/TypeScript, React, Vue & Svelte** applications.

`php artisan security:check` reads your app's configuration, routes, database settings, PHP/Blade source, frontend components, and dependency lockfiles without modifying anything. Every check lives in its own file. Any finding at or above `--fail-on` (default `medium`) exits `1`, ready for CI and pull-request gates.

## Highlights

- **90 calibrated checks** across 7 groups: `config`, `database`, `code`, `livewire`, `alpine`, `frontend`, and `dependencies`.
- **Single-pass Visitor engine + `--cache`**: per-file checks share one hot scan pass per file with a bounded 16 MB memory cap, raw-text pre-filtering, and optional SHA-1 content-hash caching (`--cache`) for sub-second repeat runs.
- **1-hop intra-method taint tracking**: tracks variables assigned from HTTP request inputs across lines (`$url = $request->input('url'); Http::get($url);`) while clearing taint on `match`, `in_array`, `basename`, `realpath`, `(int)`, and `$request->validated()`.
- **Comment & string-literal aware**: PHP `token_get_all` masking, Blade `{{-- ... --}}` stripping, and a JS/TS/JSX/Vue/Svelte lexer prevent false findings on comments and docs strings — and ensure commented-out authorization calls never silence real holes.
- **Strict mode, baselines & diff scanning**: `--strict` elevates defense-in-depth findings and enables strict checks; `--baseline` / `--generate-baseline` lets legacy apps fail CI only on *new* regressions; `--diff=<ref>` / `--staged` scans only changed files.
- **CI-ready outputs**: human-readable text, `--json` / `--format=json`, **SARIF 2.1.0** (`--format=sarif` for GitHub Code Scanning), and **GitHub Actions annotations** (`--format=github`).

## Install

```bash
composer require --dev olgunozoktas/laravel-security-check
```

## Usage

```bash
php artisan security:check                                       # run every group
php artisan security:check --strict                              # strict mode + ignore-reason enforcement
php artisan security:check --only=database,code --fail-on=high   # narrow by group or check name
php artisan security:check --except=dependencies                 # exclude groups or checks
php artisan security:check --offline                             # skip network audits (composer/npm audit)
php artisan security:check --diff=origin/dev                     # scan only changed files vs a git ref
php artisan security:check --staged                              # scan only git-staged files (pre-commit)
php artisan security:check --cache                               # reuse cached findings for unchanged files
php artisan security:check --generate-baseline=security-baseline.json
php artisan security:check --baseline=security-baseline.json     # fail only on new findings
php artisan security:check --json                                # machine-readable JSON
php artisan security:check --format=sarif > security.sarif       # GitHub Code Scanning SARIF 2.1.0
php artisan security:check --format=github                       # GitHub Actions PR annotations
php artisan security:check --list                                # list all discovered checks
```

Without installing the package into an app, run the standalone CLI from this repository:

```bash
bin/security-check /path/to/laravel-app [--only=...] [--except=...] [--fail-on=medium] [--format=text|json|sarif|github] [--strict] [--offline] [--diff=<ref>] [--staged] [--baseline=<file>] [--generate-baseline=<file>] [--cache] [--list]
```

Exit codes: `0` = no finding at or above `--fail-on`, `1` = finding at or above `--fail-on`, `2` = invalid option or app boot failure.

## GitHub Actions (SARIF Code Scanning)

```yaml
- name: Run Laravel Security Check
  run: php artisan security:check --strict --offline --format=sarif > security.sarif
  continue-on-error: true

- name: Upload SARIF to GitHub Security
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: security.sarif
```

## What a finding means

A finding is a **candidate, not a verdict**: static analysis sees the code shape, not every runtime data flow. Each finding reports `file:line`, why the shape is risky, and a concrete fix.

- **high**: a live vulnerability when the shape matches reality (SQL injection, command injection, unsafe `unserialize`, Zip Slip, unguarded Livewire mutator or `#[On]` listener, unsigned webhook, unscoped user cache key, leaked secret, disabled TLS verification, `VITE_*` secret).
- **medium**: a dangerous pattern that becomes exploitable with untrusted input or misconfiguration (raw Blade `{!! !!}`, Alpine expression injection, React `dangerouslySetInnerHTML`, Vue `v-html`, missing `postMessage` origin check, Inertia full-User sharing, unvalidated Livewire `#[Validate]` action, non-atomic balance updates, SVG uploads, public Vite source maps).
- **low**: defense-in-depth or confirm-intent warnings (public POST route, `$guarded = []`, missing security headers, non-expiring Sanctum tokens, missing SRI on CDN assets). Elevated to `medium` under `--strict`.
- **info**: an audit check that could not run (for example `composer` or `npm` unavailable or offline).

A check that throws is reported as a `medium` finding (`The check failed: …`), never as a silent pass.

## Inline suppressions

When a line has been reviewed and verified safe, add a directive inside a **real comment** on the same line or the line directly above it (markers inside string literals are ignored). Use `ignore-until(YYYY-MM-DD)` for time-boxed debt; expired directives automatically stop suppressing findings and emit `inline-ignore-expired`. In `--strict` mode, every suppression must include a reason.

```php
// security-check:ignore[raw-sql] $column is validated by match() above
$query->orderByRaw("$column DESC");

// security-check:ignore-until(2027-01-15)[mass-assignment] migrating legacy model to $fillable
protected $guarded = [];
```

```blade
{{-- security-check:ignore[unescaped-blade] sanitized by HTMLPurifier --}}
{!! $cleanHtml !!}
```

```tsx
// security-check:ignore[react-dangerous-html] trusted compile-time SVG
<div dangerouslySetInnerHTML={{ __html: iconSvg }} />
```

## The checks

| Group | Check | What it finds |
|---|---|---|
| `alpine` | `blade-in-alpine-expression` | Server data inside an Alpine expression attribute (`x-data`, `x-init`, `@click`, `:bind` …): HTML-escaping does not protect JavaScript. Respects `safe_alpine_expressions` and skips Blade `<x-...>` component props. |
| `alpine` | `persisted-secret` | `$persist` writes plain-text `localStorage` that any script on the origin reads and that survives logout. |
| `alpine` | `url-binding` | An Alpine-bound `href`, `src`, `action` or `formaction` without scheme validation. Skips `<x-...>` Blade component props and configured `safe_url_functions`. |
| `alpine` | `x-html` | `x-html` writes into `innerHTML` and compiles Alpine directives inside it (skips `DOMPurify.sanitize(...)`). |
| `code` | `broadcast-channels` | `routes/channels.php` callbacks unconditionally returning `true`, letting any authenticated user subscribe to private/presence WebSocket channels. |
| `code` | `client-file-name` | An upload stored under `getClientOriginalName()`: path traversal, `.php` extensions and filename collisions are client-controlled. |
| `code` | `code-execution` | Dynamic PHP code execution sinks: `eval()`, `create_function()`, `preg_replace` `/e`, request/taint-controlled `include`/`require`, `call_user_func` and `Blade::render`/`compileString`. |
| `code` | `command-injection` | Shell execution (`exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, real tokenizer backticks, `Process::run` string commands) built from variables or tainted request inputs without argument arrays or `escapeshellarg()`. |
| `code` | `csrf-exceptions` | URIs excluded from CSRF verification (wildcards outside webhooks flagged as medium). |
| `code` | `debug-leftovers` | `phpinfo()`, `xdebug_info()`, `dd()`, `dump()`, `var_dump()`, `ray()`, `@dd` and `@dump` left in application code or views. |
| `code` | `env-outside-config` | `env()` outside `config/`: returns `null` after `php artisan config:cache`. |
| `code` | `forms-without-csrf` | A Blade POST `<form>` missing `@csrf`. |
| `code` | `insecure-tls` | Disabled TLS verification (`Http::withoutVerifying()`, `CURLOPT_SSL_VERIFYPEER => false`, `'verify' => false`, `'verify_peer' => false`). |
| `code` | `login-throttle` | A `POST /login` or `two-factor-challenge` route without rate limiting. |
| `code` | `mass-assignment` | `$guarded = []`, `Model::unguard()`, or writing `$request->all()`/`$request->input()` directly into a model. |
| `code` | `non-expiring-signed-url` | Permanent `URL::signedRoute()` used for auth, magic-login, verification, reset, invite, impersonate, download or billing flows instead of `URL::temporarySignedRoute()`. |
| `code` | `open-redirect` | Redirecting to request-supplied or 1-hop tainted URLs (`redirect()`, `redirect()->away()`, `header('Location: ...')`). |
| `code` | `path-traversal` | Filesystem or `Storage` read/write/delete/download paths derived from request input or 1-hop tainted variables without `basename()`/`realpath()`. |
| `code` | `raw-sql` | Raw SQL (`DB::select`/`selectOne`/`scalar`/`raw`/`unprepared`, `*Raw`, `sprintf`, `PDO::query`/`exec`) built from interpolated, concatenated or 1-hop tainted variables. |
| `code` | `secrets-in-code` | Hardcoded live secrets (Stripe, AWS, private keys, GitHub, Slack, Google/Firebase, OpenAI, Anthropic, SendGrid, Mailgun, npm), remote DB URIs with passwords, or tracked `.env`/key files in git. |
| `code` | `sensitive-data-in-logs` | Logging raw `$request->all()`, headers, passwords, tokens or secrets, or attaching secret keys to visible `Context::add()`. |
| `code` | `session-fixation` | Manual `Auth::login()`/`attempt()` without `session()->regenerate()` or `Auth::logout()` without `session()->invalidate()`. |
| `code` | `ssrf-request` | Outbound HTTP requests (`Http::*`, `curl_init`, Guzzle `->request`) made to request-supplied or 1-hop tainted URLs. |
| `code` | `svg-upload-allowed` | Upload validation rules (`mimes:`, `mimetypes:`, `extensions:`, `File::types`) explicitly permitting SVG files (stored XSS risk). |
| `code` | `unencrypted-sensitive-job` | Queued `ShouldQueue` jobs holding password/token/secret/card/SSN properties without implementing `ShouldBeEncrypted`. |
| `code` | `unescaped-blade` | `{!! !!}` raw HTML output and `json_encode()` in Blade without `JSON_HEX_TAG`. |
| `code` | `unprotected-routes` | State-changing routes (`POST`, `PUT`, `PATCH`, `DELETE`) without `auth`, `signed`, `can` or role/permission middleware. |
| `code` | `unsafe-deserialization` | `unserialize()` without `['allowed_classes' => false]` and dynamic `phar://` stream wrapper paths. |
| `code` | `unscoped-cache-key` | `Cache::remember()` / `rememberForever()` using a static literal key while reading `auth()`/`$request->user()` inside the callback (cross-user leak). |
| `code` | `unvalidated-uploads` | Uploaded files stored in a file with no MIME/type validation rule (`mimes`, `mimetypes`, `image`, `File::types`). |
| `code` | `variable-overwrite` | `extract()` without `EXTR_SKIP` and 1-argument `parse_str()` overwriting local PHP variables. |
| `code` | `weak-authorization` | `loginUsingId`/`onceUsingId` from request input, unconditional `Gate::before(fn () => true)`, and `withoutMiddleware()` stripping auth/CSRF. |
| `code` | `weak-cryptography` | `md5`/`sha1` password hashing, predictable RNG (`rand`/`mt_rand`/`uniqid`) for tokens/OTPs, ECB/DES/RC4 ciphers, loose `==`/`!=` on secrets, and non-constant-time `===` on HMAC/signatures. |
| `code` | `webhook-signature` | Webhook POST/PUT/PATCH routes whose controller lacks webhook signature verification middleware or HMAC/SDK signature checks. |
| `code` | `xxe-injection` | External XML entity flags (`LIBXML_NOENT`, `LIBXML_DTDLOAD`, `libxml_disable_entity_loader(false)`). |
| `code` | `zip-slip` | `ZipArchive::extractTo()` without validating archive entry names against `..` directory traversal. |
| `config` | `app-key` | Empty or short (`< 32` byte) `APP_KEY`. |
| `config` | `auth-config` | Weak `app.cipher`, low bcrypt rounds (`< 10`), unthrottled password reset brokers, non-expiring Sanctum tokens, and private `local` disk rooted under `public/`. |
| `config` | `cookie-encryption-bypass` | Cookies excluded from `EncryptCookies` (`encryptCookies(except: [...])`), high severity for auth/session/token/secret cookie names. |
| `config` | `cors` | Wildcard CORS origins (`*` or `.*` pattern), high severity when `supports_credentials` is enabled. |
| `config` | `debug-mode` | `APP_DEBUG=true` outside `local` and `testing`. |
| `config` | `dev-tools-in-production` | Debug tools (Debugbar, Query Detector, Clockwork, Ray, Pail, Boost) in Composer `require` instead of `require-dev`, or Telescope enabled in production. |
| `config` | `https-in-production` | Plain `http://` `APP_URL` in production. |
| `config` | `public-files` | Sensitive files under `public/` (`.env*`, `.git`, dumps, `.sql`, `.sqlite`, `.bak`, `.log`, `.pem`, `.key`, `phpinfo.php`, `adminer.php`, `.DS_Store`). |
| `config` | `security-headers` | Unsafe CSP directives (`'unsafe-eval'`, `'unsafe-inline'` without nonce/hash in `script-src`, `default-src *`) and missing HTTP security headers in production or `--strict`. |
| `config` | `session-cookies` | `session.http_only = false`, `session.secure = false` in production, or `session.same_site = none/null`. |
| `config` | `trusted-proxies` | Wildcard trusted proxies (`trustProxies(at: '*')` / `$proxies = '*'`) allowing IP and Host header spoofing when directly reachable. |
| `database` | `atomic-balance-mutation` | Non-atomic read-modify-write on `balance`/`credits`/`wallet_balance`/`quota`/`stock`/`inventory` outside `DB::transaction()` / `lockForUpdate()`. |
| `database` | `cli-db-password-exposure` | Passing database passwords on `mysqldump`/`mysql`/`pg_dump`/`psql` command lines (`-p`, `--password=`, `PGPASSWORD=`) visible in `ps aux`. |
| `database` | `database-config-hardening` | Empty production DB passwords, root/postgres/sa superusers, `PDO::ATTR_EMULATE_PREPARES`, `MYSQL_ATTR_MULTI_STATEMENTS`, `MYSQL_ATTR_LOCAL_INFILE`, disabled MySQL `strict` mode, unencrypted remote production connections, and SQLite files inside `public/`. |
| `database` | `destructive-migrations` | Hardcoded weak or plaintext passwords in production migrations/seeders and interpolated `DB::unprepared()` in migrations. |
| `database` | `dynamic-sql-identifiers` | Request input, 1-hop tainted variables or unvalidated Livewire properties passed as SQL column names, table names, JSON paths or sort directions. |
| `database` | `eloquent-strict-mode` | Strict mode (`--strict`): verifies `Model::shouldBeStrict()`/`preventSilentlyDiscardingAttributes()` and `Relation::enforceMorphMap()` in `app/Providers/`. |
| `database` | `scoped-route-bindings` | Nested parent/child routes missing `->scopeBindings()` or explicitly calling `->withoutScopedBindings()`. |
| `database` | `sensitive-columns-exposure` | Privileged/secret columns in Eloquent `$fillable` (`is_admin`, `role`, `balance`, `stripe_id`, `two_factor_secret` …), `makeVisible()` on secrets/passwords, and secret casts stored unencrypted. |
| `database` | `unsafe-db-operations` | Runtime `DB::unprepared()`, disabled foreign key constraints, `withoutGlobalScopes()`, `ddRawSql()`, and `DB::enableQueryLog()` in application code. |
| `dependencies` | `composer-audit` | Runs `composer audit --locked` to report installed PHP packages with known security advisories. |
| `dependencies` | `dependency-lockfiles` | Insecure `http://` or `git://` package URLs, `secure-http: false` in `composer.json`, and missing application lockfiles. |
| `dependencies` | `npm-audit` | Runs `npm audit --omit=dev --json` on `package-lock.json` to report vulnerable production JS/React/Vue dependencies. |
| `frontend` | `client-storage-secrets` | Storing auth tokens, JWTs, API keys or passwords in `localStorage`, `sessionStorage`, or JS-writable `document.cookie`. |
| `frontend` | `dom-xss-sinks` | Unsanitized dynamic values written to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `$(...).html()` in JS/TS/JSX/TSX/Vue/Svelte and Blade `<script>` blocks. |
| `frontend` | `fetch-credentials-untrusted` | `fetch(..., { credentials: 'include' })` or `axios` `withCredentials: true` targeting URLs derived from query/hash/referrer input. |
| `frontend` | `frontend-env-leak` | Secret-named `VITE_*`, `MIX_*`, `NEXT_PUBLIC_*`, `NUXT_PUBLIC_*` or `REACT_APP_*` variables exposed in client bundles. |
| `frontend` | `inertia-shared-props-leak` | Sharing raw `$request->user()`/`Auth::user()` models (all columns & loaded relations) or secret `config()`/`env()` keys into Inertia props. |
| `frontend` | `insecure-iframe` | `<iframe>` combining `sandbox="allow-scripts allow-same-origin"` (sandbox escape) or dynamic `src` without `sandbox`. |
| `frontend` | `js-dynamic-code-execution` | Browser `eval()`, `new Function()`, string-argument `setTimeout`/`setInterval`, and URL-tainted dynamic `import()`. |
| `frontend` | `js-open-redirect` | Client-side navigation (`location.href`, `location.assign`, `location.replace`, `window.open`) driven directly from URL query/hash/referrer parameters. |
| `frontend` | `js-weak-random` | Predictable `Math.random()` used for tokens, nonces, CSRF values, OTPs, secrets or session IDs. |
| `frontend` | `jwt-decode-without-verify` | `jwt.decode()`/`jwtDecode()` parsing JWT claims without signature verification. |
| `frontend` | `post-message-origin` | `addEventListener('message', ...)` handlers missing an `event.origin` check and `postMessage(..., '*')` sending sensitive data. |
| `frontend` | `react-dangerous-html` | React `dangerouslySetInnerHTML` without a sanitizer, unescaped `JSON.stringify` in script tags, `javascript:` JSX URLs, and URL-tainted `href`/`src`/`action` props. |
| `frontend` | `store-persist-secrets` | Zustand, Redux (`redux-persist`) or Pinia store persistence serializing auth tokens, JWTs, secrets or passwords to browser storage. |
| `frontend` | `subresource-integrity` | External CDN `<script>` and `<link rel="stylesheet">` tags missing Subresource Integrity (`integrity="sha384-..."`). |
| `frontend` | `unsafe-target-blank` | External or dynamic `<a target="_blank">` links with `rel="opener"` or missing `rel="noopener noreferrer"`. |
| `frontend` | `vite-source-maps` | `vite.config.*` setting `sourcemap: true` or `'inline'`, exposing full unminified frontend source code in production. |
| `frontend` | `vue-dangerous-html` | Vue `v-html` and Svelte `{@html}` without a sanitizer, and Vue `javascript:` / `$route.query` URL bindings. |
| `livewire` | `computed-cache-without-key` | `#[Computed(cache: true)]` with no `key:`: cached globally across all users instead of per user/tenant. |
| `livewire` | `event-listener-auth` | `#[On(...)]` public Livewire listener that writes records without authorization (browsers can call it via `__dispatch`). |
| `livewire` | `file-upload-config` | Livewire `temporary_file_upload` missing `rules` or with empty `middleware` when `WithFileUploads` is used. |
| `livewire` | `identity-public-property` | Public properties named for protected PII/secret fields (`email`, `token`, `password`, `apiKey` …) serialized into `wire:snapshot`. |
| `livewire` | `lazy-mount-secrets` | Passing tokens, secrets or signed URLs as mount props to a `lazy` Livewire component (base64-encoded in page HTML). |
| `livewire` | `livewire-update-throttle` | Strict mode (`--strict`): verifies the Livewire update endpoint carries `throttle` middleware. |
| `livewire` | `middleware-not-repeated` | Livewire pages behind non-persistent middleware (`permission:`, `role:`, `password.confirm`) that does not re-run on update requests. |
| `livewire` | `model-on-public-property` | Public properties typed as Eloquent `Model`/`Collection` publishing class names and primary keys in `wire:snapshot`. |
| `livewire` | `payload-limits` | Partial `config('livewire.payload')` overrides whose shallow merge silently disables omitted DoS caps (`max_size`, `max_nesting_depth`, `max_calls`, `max_components`). |
| `livewire` | `public-page-props` | Public array prop bags (`$props`, `$pageProps`, `$payload`, `$data`) exposed and writable in `wire:snapshot`. |
| `livewire` | `unauthorized-mutator` | Public Livewire mutator methods that persist records without authorization. |
| `livewire` | `untyped-public-property` | Untyped public properties letting the browser supply arbitrary types. |
| `livewire` | `url-writable-identifier` | `#[Url]` record-identifier properties without `#[Locked]`. |
| `livewire` | `validate-attribute-without-call` | Components using real-time `#[Validate]` whose persisting actions omit `$this->validate()`. |

## Your own checks

Drop a class implementing `Olgun\SecurityCheck\Check` (or extending `BaseCheck` / `BaseFileCheck`) into `app/SecurityChecks/` (namespace `App\SecurityChecks`). `CheckRegistry` discovers it automatically — nothing is registered by hand. Extending `BaseFileCheck` opts into the single-pass file Visitor and `--cache`. A check must only read and never mutate application state.

## Config

Publish the configuration file:

```bash
php artisan vendor:publish --tag=security-check-config
```

Available keys in `config/security-check.php`:

- `checks_path` / `checks_namespace`: directory and namespace for custom application checks.
- `public_routes`: URI patterns (`Str::is()`) intentionally callable without auth middleware.
- `safe_raw_output`: regex for intentional `{!! !!}` Blade expressions.
- `safe_alpine_expressions`: array of exact expressions (or `expression => reason` pairs) or regex string for intentional server-built Alpine code.
- `safe_url_functions`: list of JS sanitizer helper names allowed in Alpine URL bindings (e.g. `['safeUrl']`).
- `ignore_paths`: glob patterns (`Str::is()`) excluded from reporting.
- `disabled_checks`: check names or groups turned off by default.
- `frontend_paths`: folders scanned for JS, TypeScript, React, Vue, and Svelte files.
- `cache_path`: location of the per-file SHA-1 cache used when `--cache` is passed.
