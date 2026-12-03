# Taint Tracking, Architecture & Benchmarks

This document explains how `laravel-security-check` stays both accurate and fast on large Laravel codebases without calling external LLMs.

---

## 1. Design Patterns & Architecture

| Component | Pattern | Responsibility |
| --- | --- | --- |
| `Runner` | **Facade** | Coordinates check discovery, `--only`/`--except`/`disabled_checks`, `--strict` elevation, `IgnoreFilter`, `Baseline`, `ResultCache`, sorting, and report construction. |
| `CheckRegistry` + `FileCheck` / `BaseFileCheck` / `LivewireFileCheck` | **Visitor** | Buckets all file checks by relative path and visits each file **once** while its raw text, comment/string-masked lines, and taint map stay hot in memory. |
| `PostFileCheck` | **Interface Segregation** | Lets a `FileCheck` (such as `SecretsInCode`) also execute a single repository-wide pass (`runGlobal()`) after the cached per-file loop. |
| `ResultCache` | **Proxy / Cache** | Stores per-file findings keyed by file SHA-1, active check list, `--strict` flag, and `config/security-check.php` hash. |
| `BaseCheck` / `BaseFileCheck` | **Template Method** | Derives machine check names, reads docblock summaries for `--list`, defines `appliesToDiff()`, and constructs uniform `Finding` value objects. |
| `ReportFormatter` (`Text`, `Json`, `Sarif`, `GithubActions`, `Markdown`, `Junit`) | **Strategy** | Keeps formatting logic decoupled from `Report` and makes new CI formats a single self-contained class. |
| `SecurityStandards` | **Metadata Registry** | Single source of truth for CWE IDs, OWASP Top 10 (2021) categories, and `--explain=<check>` vulnerable/fixed examples across all 100 checks. |

---

## 2. Comment & String Masking (`SourceMasker`)

Before inspecting code, `SourceFiles` exposes language-aware masked views that preserve exact 1-based line numbers:

- **PHP (`phpLines`, `phpCodeLines`)**: uses PHP's built-in `token_get_all()` tokenizer to strip `T_COMMENT` / `T_DOC_COMMENT` (and optionally plain literal string interiors while preserving interpolated double-quoted strings for SQL/command checks).
- **Blade (`bladeLines`)**: strips `{{-- ... --}}` comments while keeping newlines intact.
- **JS / TS / JSX / TSX / Vue / Svelte (`jsLines`)**: state-machine lexer preserving strings, template literals, and regex literals while stripping `//`, `/* */`, and SFC `<!-- -->` comments.
- **Inline comments (`commentsByLine`)**: computed lazily *only* for files that actually produced a finding, guaranteeing that `security-check:ignore` directives inside string literals are ignored.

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

Use `--profile` on your own repository to inspect cache hits/misses and the top 15 slowest checks.
