# Checks read comments as code: a comment that quotes code raises a finding

Created: 2026-11-06 (UTC)
Priority: **P2**
GitHub Issue: [#7](https://github.com/olgunozoktas/laravel-security-check/issues/7)
Done: 2026-12-03 — implemented via SourceMasker (PHP tokenizer comments & plain string masking, Blade comment stripping) and covered in Pest tests.
Tags: false-finding, checks, back-end
Size: S
Status legend: `- [ ]` = to do, `- [x]` = implemented

## Context

- A first run of v0.1.1 on a Laravel application: four of its findings were inside comments.
- The shapes: a PHP comment that quotes `->update($request->all())` raises `mass-assignment`; a PHP comment that quotes
  `env('SOME_KEY')` raises `env-outside-config`; a Blade comment (`{{-- … --}}`) that quotes a raw-output tag raises
  `unescaped-blade`.
- A PHP string that quotes `$guarded = []` as docs text raises `mass-assignment` (low). The same rule applies: text that only names the risk is not code.
- The app reworded its comments to get past them. A check that cannot be silenced except by rewording a comment teaches
  people to stop writing comments that name the risk, which is the opposite of the goal.

## Items

- [x] Strip PHP comments (`//`, `#`, `/* … */`, PHPDoc) before the code checks read a file, with the PHP tokenizer
      (`T_COMMENT`, `T_DOC_COMMENT`), and keep the line numbers.
- [x] Strip Blade comments (`{{-- … --}}`) before the Blade checks read a view, and keep the line numbers.
- [x] Decide for PHP string literals: a `mass-assignment` shape inside a quoted string (docs text) is not code. Skip
      `T_CONSTANT_ENCAPSED_STRING` for the code checks where the shape needs real PHP (keep `raw-sql`, which reads strings).
- [x] Tests: each shape above inside a comment is silent; the same code outside a comment is still found.

## Acceptance

- The three shapes raise no finding inside a comment, and still raise one in code.

## Tradeoffs & risks

- Code in a comment is never run, so skipping it loses no real finding.

## How to work on this

- Every change to this package gets its tests, written and run (`vendor/bin/pest`); run the changed package on one
  Laravel app before the tag (`bin/security-check <app folder>`).
