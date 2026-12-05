# Stop Reporting rand() for a Version Nonce as Weak Cryptography

Created: 2026-12-04 00:18:47
Priority: **P2** (a false High finding on safe code; not P1, because the finding is noise, not a missed risk)
GitHub Issue: [#38](https://github.com/olgunozoktas/laravel-security-check/issues/38)
Done: 2026-12-05 — fixed with tests on branch `fix/five-false-findings` (PR to `dev`); ships in v0.4.2
Tags: back-end, security, go
Approved: 2026-12-05 (the owner's go)
Group: Code checks
Need: measured 2026-12-04 00:18 UTC: a full `security:check` scan of one Laravel application with v0.4.1 reported 1 High `weak-cryptography` finding on `'versionNonce' => rand(1, 999999999)`, an element version key of a drawing format, not a secret; read by hand, it is false. Source: `SecretName::parts('versionNonce')` gives `['version', 'nonce']`, and `nonce` is in `WeakCryptography::SECRET_WORDS`.
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

The weak-random rule of `weak-cryptography` (`src/Checks/Code/WeakCryptography.php`) reports `rand()`, `mt_rand()`,
`uniqid()`, `str_shuffle()` and `array_rand()` on a line that names a secret word (`SECRET_WORDS`). `SecretName`
(`src/SecretName.php`) splits each name into word parts, so `$resetToken` matches `token` and `$shipping` does not
match `pin`.

The word `nonce` has two meanings. A cryptographic nonce (an OAuth `nonce`, a CSP `nonce`, an encryption IV) must be
unpredictable. A version nonce (`versionNonce`, `version_nonce`), used by drawing and collaboration formats to break
ties between two edits, only needs to differ: a predictable value is safe. The check reports both as High:

```php
$element = ['id' => $id, 'version' => 1, 'versionNonce' => rand(1, 999999999)];
```

## Context and token budget

- Required context: `src/Checks/Code/WeakCryptography.php`, `src/SecretName.php`, the weak-random part of
  `tests/CheckAccuracyTest.php` (the test with `$shipping = array_rand($methods)`).
- Excluded context: the other code checks, `src/Checks/Frontend/JsWeakRandom.php` (a separate JavaScript check; change it only if the same case shows there), the engine.
- Estimated context pack: approximately 4k tokens (estimated: UTF-8 bytes / 4 over the check, 5,175 bytes, and
  `SecretName`, 2,675 bytes, measured 2026-12-04, plus one test).
- Estimated delivery budget: S, 1 loop cycle and 15k–30k total tokens.
- Measured usage: Unknown until execution; populated from the lease ledger when available.

## Items

- [x] **Add a list of non-secret qualifiers to `WeakCryptography`:** a name whose parts hold `nonce` together with
  `version` (`versionNonce`, `version_nonce`, `VERSION_NONCE`) is not a secret name for the weak-random rule. Do it in
  the check (for example a `NOT_SECRET` list of word pairs that `SecretName::any()` results are filtered by), not in
  `SecretName`, so that other checks keep their meaning.
- [x] **Keep every other `nonce`:** `$nonce`, `$cspNonce`, `$oauthNonce` and `'nonce' => rand()` still give High.
- [x] **Add a CHANGELOG line** under `[Unreleased]` → `Fixed`: "weak-cryptography: rand() for a version nonce
  (versionNonce) is no longer reported as a weak secret."
- [x] **Add test cases in `tests/CheckAccuracyTest.php`:** `'versionNonce' => rand(1, 999999999)` and
  `$version_nonce = mt_rand();` give no finding; `$nonce = rand();` and `'cspNonce' => uniqid()` give High.

## Acceptance

- `vendor/bin/pest tests/CheckAccuracyTest.php --filter="<the weak-random test name>"` passes, with the new cases.
- `php artisan security:check --only=weak-cryptography` on a Laravel application with
  `'versionNonce' => rand(1, 999999999)` prints no finding; with `$nonce = rand();` it prints one High finding.
- What the owner sees: the scan stops reporting drawing version keys as weak secrets.

## Tradeoffs & risks

- A code base that really uses a value named `versionNonce` as a secret loses the finding. That use is very unlikely:
  the name says the value orders versions.
- Out of scope: a general list of non-secret qualifiers for every secret word (for example `tokenizer`, `pinned`):
  `SecretName` already handles most of them by whole word parts.

## How to work on this

1. Read the files named under "Required context".
2. Add the qualifier filter and the CHANGELOG line, as the Items say.
3. Add the test cases (a change to this package gets its tests), then run
   `vendor/bin/pest tests/CheckAccuracyTest.php --filter="<the weak-random test name>"`.
4. Break the fix in a proof copy (remove the filter) and see the new test fail.
5. Open the PR to `dev` for [`docs/backlog/P2-2026-12-04-001847-weak-random-version-nonce-false-finding.md`](P2-2026-12-04-001847-weak-random-version-nonce-false-finding.md).
