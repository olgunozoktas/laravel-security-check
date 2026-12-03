# Faster cold scans: one PHP tokenizer pass, cached folder walks, check gates, PCRE JIT for the scan, fast JS lexer; cache key holds the check code

Date: 2026-12-04 01:23 +0300. Agent: claude.

- **What changed:** `SourceMasker::scanPhp()` gives both masked PHP views and the backtick shell lines in one tokenizer pass, and `SourceFiles` fills all three caches from it. `SourceTree` walks each root folder once and serves its subfolders. `Runner::enablePcreJit()` turns the PCRE JIT on for the scan and the old ini value comes back after it. `JsLexer` copies plain runs with `strcspn`. `command-injection` and `weak-cryptography` skip files that cannot match. `Context::cacheFingerprint()` holds a content hash of `src/` and of `checks_path`.
- **The command:** `php artisan security:check --profile` (or `bin/security-check <app> --offline --profile`) shows the scan time; `vendor/bin/pest tests/EnginePerformanceTest.php` runs the tests of this change.
- **When to run it:** after a change to `SourceMasker`, `JsLexer`, `SourceTree`, `SourceFiles` or a check gate: compare the findings of a real app before and after the change; they must be the same.
- **What it must never do:** a gate or a fast path must never change a finding. A gate on the raw text must match every file that its rule can match on the masked line (a comment between two tokens becomes spaces). The scan must never leave `pcre.jit` changed after it ends.
