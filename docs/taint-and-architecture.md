# Taint Tracking, Architecture & Benchmarks

This document explains how `laravel-security-check` stays both accurate and fast on large Laravel codebases without calling external LLMs.

---

## 1. Design Patterns & Architecture

| Component | Pattern | Responsibility |
| --- | --- | --- |
| `Runner` | **Facade** | Coordinates check discovery, `--only`/`--except`/`disabled_checks`, `--strict` elevation, `IgnoreFilter`, `Baseline`, `ResultCache`, sorting, and report construction. |
| `CheckRegistry` + `FileCheck` / `BaseFileCheck` / `LivewireFileCheck` | **Visitor** | Buckets all file checks by relative path and visits each file **once** while its raw text, comment/string-masked lines, and taint map stay hot in memory. |
| `PostFileCheck` | **Interface Segregation** | Lets a `FileCheck` (such as `SecretsInCode`) also execute a single repository-wide pass (`runGlobal()`) after the cached per-file loop. |
| `ResultCache` | **Proxy / Cache** | Stores per-file findings keyed by file SHA-1, active check list, `--strict` flag, `config/security-check.php` hash, and a content hash of the package's checks and of the app's own checks (`checks_path`), so an upgrade or an edited check never reuses old findings. |
| `SourceTree` | **Cache** | Walks each root folder once per run; a folder inside a walked root (`app/Providers` after `app`) is served from that walk. A folder that a root walk skips or does not enter (a skipped name or prefix, a symbolic link) is walked on its own. |
| `BaseCheck` / `BaseFileCheck` | **Template Method** | Derives machine check names, reads docblock summaries for `--list`, defines `appliesToDiff()`, and constructs uniform `Finding` value objects. |
| `ReportFormatter` (`Text`, `Json`, `Sarif`, `GithubActions`, `Markdown`, `Junit`) | **Strategy** | Keeps formatting logic decoupled from `Report` and makes new CI formats a single self-contained class. |
| `SecurityStandards` | **Metadata Registry** | Single source of truth for CWE IDs, OWASP Top 10 (2021) categories, and `--explain=<check>` vulnerable/fixed examples across all 100 checks. |

---

## 2. Comment & String Masking (`SourceMasker`)

Before inspecting code, `SourceFiles` exposes language-aware masked views that preserve exact 1-based line numbers:

- **PHP (`phpLines`, `phpCodeLines`)**: uses PHP's built-in `token_get_all()` tokenizer to strip `T_COMMENT` / `T_DOC_COMMENT` (and optionally plain literal string interiors while preserving interpolated double-quoted strings for SQL/command checks). One tokenizer pass (`SourceMasker::scanPhp()`) gives both views and the lines of backtick shell expressions that hold a variable; it copies runs of the source and splices only at comments and strings.
- **Blade (`bladeLines`)**: strips `{{-- ... --}}` comments while keeping newlines intact.
- **JS / TS / JSX / TSX / Vue / Svelte (`jsLines`)**: state-machine lexer (`JsLexer`) preserving strings, template literals, and regex literals while stripping `//`, `/* */`, and SFC `<!-- -->` comments. A run without a character that starts a comment, a string, a template or a regex is copied in one step (`strcspn`); only its last token sets the regex-start state.
- **Inline comments (`commentsByLine`)**: computed lazily *only* for files that actually produced a finding, guaranteeing that `security-check:ignore` directives inside string literals are ignored.

### Regular expressions and the PCRE JIT

Most checks are regular expressions. Some PHP builds ship with `pcre.jit=0` in their ini. `Runner` turns the JIT on for the scan when the PHP build supports it, and puts the old ini value back when the scan ends. A system that refuses JIT memory falls back to the PCRE interpreter without a warning. The findings are the same with and without the JIT.

### Memory Bounds

On large repositories (3,000+ files), caching exploded line arrays for every file exhausts PHP's default 128 MB memory limit. `SourceFiles` enforces:

- A **16 MB byte cap** on raw and masked string caches.
- **Single-file hot caches** for exploded line arrays and taint maps (ideal for the single-pass Visitor loop).
- Automatic skipping of files over **1 MB**, build output folders (`public/build/`, `dist/`, `node_modules/`, `vendor/`), and minified JS bundles (`*.min.js` or long single-line bundles).

---

## 3. 1-Hop Intra-Method Taint Tracking (`TaintTracker`)

`TaintTracker::taintMap()` tracks variables assigned from HTTP request sources within each PHP function/method scope across 1-to-2 hops:

```php
// Flagged even though $url is not directly $request->input() on the sink line:
$url = $request->input('webhook');
$endpoint = $url . '/hook';
Http::post($endpoint, $payload);
```

### Tracked sources
- `$request->input()`, `query()`, `post()`, `get()`, `string()`, `header()`, `cookie()`, `route()`, `all()`, `only()`, `except()`, dynamic `$request->foo`
- `request('key')`, `request()->...`
- `$_GET[...]`, `$_POST[...]`, `$_REQUEST[...]`, `$_COOKIE[...]`

### Sanitizers & guards that clear taint
- Allow-lists: `match (...)`, `in_array($var, ...)`, `array_key_exists($var, ...)`, `preg_match(..., $var)`
- Path & shell sanitizers: `basename()`, `realpath()`, `escapeshellarg()`, `escapeshellcmd()`
- Type / validation narrowing: `(int)`, `(float)`, `(bool)`, `intval()`, `floatval()`, `boolval()`, `filter_var()`, `Str::slug()`, `Str::uuid()`, `->validated()`, `->safe()`, `->integer()`, `->float()`, `->boolean()`, `->enum()`
- Method boundaries: taint resets at every `function ...(` declaration.

### Taint-aware checks
`raw-sql`, `dynamic-sql-identifiers`, `ssrf-request`, `open-redirect`, `path-traversal`, `command-injection`, and `code-execution`.

---

## 4. Measured Performance

Measured on a 3,091-file production Laravel application (PHP 8.4, `--offline --json`):

| Mode | Checks | Files | Scan Time | Notes |
| --- | ---: | ---: | ---: | --- |
| Pre-Visitor baseline (`v0.1`-style multi-pass) | 70 | 3,091 | `16,339 ms` | Each check walked files independently |
| Single-pass Visitor (cold, no cache) | 90 | 3,091 | `2,893 ms` | **5.6x faster** with 20 more checks + taint tracking |
| Visitor + `--cache` (warm, partial coverage) | 90 | 3,091 | `816 ms` | 3,076 file cache hits / 0 misses |
| `--diff=HEAD~1` (3 changed files) | 90 | 3 | `29 ms` | Scoped to diff + `appliesToDiff()` |
| v0.3.0 engine, `pcre.jit=0` in the ini (cold, no cache) | 100 | 3,097 | `3,629 ms` | Median of 3 runs on a loaded machine |
| One tokenizer pass, folder walk cache, check gates, JIT for the scan, fast JS lexer (cold) | 100 | 3,097 | `1,393 ms` | **2.6x faster**, the same findings, max RSS 117 MB |

Use `--profile` on your own repository to inspect cache hits/misses and the top 15 slowest checks.

The first check that asks for a file pays to list, read and tokenize it, and every later check gets the cached view at
no cost. So `--profile` prints that shared work as three lines of its own, before the check lines:

- `(file lists)`: the folder walk and `applies()` of each check, before the checks run.
- `(file reads)`: the reads of the source files.
- `(tokenizer)`: the parsed views: the one PHP tokenizer pass, the Blade and JS comment masks, and the taint map.

The `(file reads)` and `(tokenizer)` lines also give the number of file reads and of views built, and the 3 checks
that asked first for the most of them. A file that the 16 MB view cache let go is read again, so the reads can be more
than the files. For example, on a Laravel app of 3,884 files:

```
  (file reads)                        192.42 ms  11789 reads; first asked by: login-throttle 3378, file-upload-config 3368, client-file-name 2283
  (tokenizer)                         374.65 ms  4598 views; first asked by: command-injection 1615, blade-in-alpine-expression 1053, dynamic-sql-identifiers 382
```

A check that asks first for many views is the check to give a cheaper gate (a `str_contains()` test before the view).
`(file lists)` in that list is the work of `applies()` and the file lists, before the checks run.

Each check line holds only the work of that check. With `--format=json`, the report has the same three values in
`shared_ms` (`lists`, `reads`, `tokenizer`), and the counts in `shared_files`
(`{"reads": {"count": 11789, "first": {"login-throttle": 3378, ...}}, "tokenizer": {...}}`).
