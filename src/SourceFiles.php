<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * The app's own source files, read lazily with a bounded memory cache and single-file hot caches for lines and
 * intra-method taint maps. Optionally restricts listing to an explicit `$onlyFiles` set (`--diff` / `--staged`).
 */
final class SourceFiles
{
    private const SKIP_SUFFIXES = ['.min.js', '.min.mjs', '.min.cjs', '.min.css', '.d.ts', '.map'];

    /** A file over this size is data, not code: it is skipped and counted. */
    public const MAX_BYTES = 1_000_000;

    /** Soft cap for cached file texts in memory (16 MB), keeping RAM low on large repositories. */
    private const MAX_CACHE_BYTES = 16_000_000;

    /** @var array<string, true> unique files read across the run */
    private array $seen = [];

    /** @var array<string, string> */
    private array $texts = [];

    /** @var array<string, string> */
    private array $phpTexts = [];

    /** @var array<string, string> */
    private array $phpCodeTexts = [];

    /** @var array<string, string> */
    private array $bladeTexts = [];

    /** @var array<string, string> */
    private array $jsTexts = [];

    /** @var array<string, array<int, string>> */
    private array $comments = [];

    private int $cacheBytes = 0;

    /** Single-file hot caches keep peak memory low while the Visitor checks one file across all checks. */
    private ?string $lastRawFile = null;

    /** @var list<string> */
    private array $lastRawLines = [];

    private ?string $lastPhpFile = null;

    /** @var list<string> */
    private array $lastPhpLines = [];

    private ?string $lastPhpCodeFile = null;

    /** @var list<string> */
    private array $lastPhpCodeLines = [];

    private ?string $lastBladeFile = null;

    /** @var list<string> */
    private array $lastBladeLines = [];

    private ?string $lastJsFile = null;

    /** @var list<string> */
    private array $lastJsLines = [];

    private ?string $lastTaintFile = null;

    /** @var array<int, array<string, true>> */
    private array $lastTaintMap = [];

    /** @var array<string, list<string>> */
    private array $lists = [];

    /** @var array<string, true> */
    private array $large = [];

    /** @var array<string, list<int>> */
    private array $backtickLines = [];

    /** @var array<string, bool> */
    private array $minified = [];

    private readonly SourceTree $tree;

    /** @param list<string>|null $onlyFiles when non-null, restricts list() to these relative paths (`--diff`/`--staged`) */
    public function __construct(
        private readonly string $base,
        private readonly ?array $onlyFiles = null,
    ) {
        $this->tree = new SourceTree($base);
    }

    /**
     * Relative paths of the files under `$dirs` whose names end with one of `$suffixes`.
     *
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    public function list(array $dirs, array $suffixes, bool $skipMinified = false): array
    {
        $key = implode(',', $dirs).'|'.implode(',', $suffixes).'|'.($skipMinified ? '1' : '0');
        if (isset($this->lists[$key])) {
            return $this->lists[$key];
        }

        if ($this->onlyFiles !== null) {
            return $this->lists[$key] = $this->filterExplicitFiles($dirs, $suffixes, $skipMinified);
        }

        $out = [];
        foreach ($dirs as $dir) {
            foreach ($this->tree->files($dir) as [$relative, $size]) {
                if ($size > self::MAX_BYTES) {
                    $this->large[$relative] = true;

                    continue;
                }
                if ($skipMinified && $this->hasSkipSuffix($relative)) {
                    continue;
                }
                if (! $this->hasAnySuffix($relative, $suffixes)) {
                    continue;
                }
                if ($skipMinified && $this->looksMinified($relative, $size)) {
                    continue;
                }
                $out[] = $relative;
            }
        }
        sort($out);

        return $this->lists[$key] = array_values(array_unique($out));
    }

    /**
     * Like list(), but never restricted by `--diff`/`--staged`: for a check that must read the unchanged files that a
     * changed file depends on (a controller that uses a changed form request).
     *
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    public function listAll(array $dirs, array $suffixes): array
    {
        $out = [];
        foreach ($dirs as $dir) {
            foreach ($this->tree->files($dir) as [$relative, $size]) {
                if ($size <= self::MAX_BYTES && $this->hasAnySuffix($relative, $suffixes)) {
                    $out[] = $relative;
                }
            }
        }
        sort($out);

        return array_values(array_unique($out));
    }

    public function text(string $relative): string
    {
        $this->seen[$relative] = true;
        if (isset($this->texts[$relative])) {
            return $this->texts[$relative];
        }
        $content = (string) @file_get_contents($this->base.'/'.$relative);
        $this->remember($this->texts, $relative, $content);

        return $content;
    }

    /** Fast SHA-1 of a file on disk for ResultCache lookup without inflating memory. */
    public function sha1(string $relative): string
    {
        $path = $this->base.'/'.$relative;

        return is_file($path) ? (string) @sha1_file($path) : '';
    }

    /** @return list<string> */
    public function lines(string $relative): array
    {
        if ($this->lastRawFile === $relative) {
            return $this->lastRawLines;
        }
        $this->lastRawFile = $relative;

        return $this->lastRawLines = explode("\n", $this->text($relative));
    }

    /** Returns the raw 1-based line text for finding display. */
    public function line(string $relative, int $line): string
    {
        return $this->lines($relative)[$line - 1] ?? '';
    }

    /** PHP source with comments stripped (line numbers preserved, strings kept). */
    public function phpText(string $relative): string
    {
        if (isset($this->phpTexts[$relative])) {
            return $this->phpTexts[$relative];
        }
        $text = $this->text($relative);
        if (! str_contains($text, '//') && ! str_contains($text, '/*') && ! str_contains($text, '#')) {
            $this->remember($this->phpTexts, $relative, $text);

            return $text;
        }

        return $this->scanPhp($relative)[0];
    }

    /** @return list<string> */
    public function phpLines(string $relative): array
    {
        if ($this->lastPhpFile === $relative) {
            return $this->lastPhpLines;
        }
        $this->lastPhpFile = $relative;

        return $this->lastPhpLines = explode("\n", $this->phpText($relative));
    }

    /**
     * Intra-method request taint map for a PHP file (single-file hot cache shared across checks in Visitor pass).
     *
     * @return array<int, array<string, true>>
     */
    public function phpTaint(string $relative): array
    {
        if ($this->lastTaintFile === $relative) {
            return $this->lastTaintMap;
        }
        $this->lastTaintFile = $relative;

        return $this->lastTaintMap = TaintTracker::taintMap($this->phpLines($relative));
    }

    /** PHP source with comments AND plain string literal interiors stripped (quotes and line numbers preserved). */
    public function phpCodeText(string $relative): string
    {
        if (isset($this->phpCodeTexts[$relative])) {
            return $this->phpCodeTexts[$relative];
        }

        return $this->scanPhp($relative)[1];
    }

    /**
     * 1-based lines where a real PHP backtick shell expression holds a variable (`$out = `ls $dir`;`).
     *
     * @return list<int>
     */
    public function phpBacktickLines(string $relative): array
    {
        if (isset($this->backtickLines[$relative])) {
            return $this->backtickLines[$relative];
        }
        if (! str_contains($this->text($relative), '`')) {
            return $this->backtickLines[$relative] = [];
        }

        return $this->scanPhp($relative)[2];
    }

    /**
     * One tokenizer pass fills all three PHP views of a file: a check that needs one view pays for the others too.
     *
     * @return array{0: string, 1: string, 2: list<int>}
     */
    private function scanPhp(string $relative): array
    {
        $views = SourceMasker::scanPhp($this->text($relative));
        if (! isset($this->phpTexts[$relative])) {
            $this->remember($this->phpTexts, $relative, $views[0]);
        }
        if (! isset($this->phpCodeTexts[$relative])) {
            $this->remember($this->phpCodeTexts, $relative, $views[1]);
        }
        $this->backtickLines[$relative] = $views[2];

        return $views;
    }

    /** @return list<string> */
    public function phpCodeLines(string $relative): array
    {
        if ($this->lastPhpCodeFile === $relative) {
            return $this->lastPhpCodeLines;
        }
        $this->lastPhpCodeFile = $relative;

        return $this->lastPhpCodeLines = explode("\n", $this->phpCodeText($relative));
    }

    /** Blade source with `{{-- ... --}}` comments stripped (line numbers preserved). */
    public function bladeText(string $relative): string
    {
        if (isset($this->bladeTexts[$relative])) {
            return $this->bladeTexts[$relative];
        }
        $masked = SourceMasker::stripBladeComments($this->text($relative));
        $this->remember($this->bladeTexts, $relative, $masked);

        return $masked;
    }

    /** @return list<string> */
    public function bladeLines(string $relative): array
    {
        if ($this->lastBladeFile === $relative) {
            return $this->lastBladeLines;
        }
        $this->lastBladeFile = $relative;

        return $this->lastBladeLines = explode("\n", $this->bladeText($relative));
    }

    /** JS/TS/JSX/TSX/Vue/Svelte source with comments stripped (line numbers preserved). */
    public function jsText(string $relative): string
    {
        if (isset($this->jsTexts[$relative])) {
            return $this->jsTexts[$relative];
        }
        $sfc = str_ends_with($relative, '.vue') || str_ends_with($relative, '.svelte');
        $masked = SourceMasker::stripJsComments($this->text($relative), $sfc);
        $this->remember($this->jsTexts, $relative, $masked);

        return $masked;
    }

    /** @return list<string> */
    public function jsLines(string $relative): array
    {
        if ($this->lastJsFile === $relative) {
            return $this->lastJsLines;
        }
        $this->lastJsFile = $relative;

        return $this->lastJsLines = explode("\n", $this->jsText($relative));
    }

    /**
     * Real comment text per 1-based line number (computed lazily only for files that have findings).
     *
     * @return array<int, string>
     */
    public function commentsByLine(string $relative): array
    {
        return $this->comments[$relative] ??= SourceMasker::commentsByLine($relative, $this->text($relative));
    }

    public function exists(string $relative): bool
    {
        return file_exists($this->base.'/'.$relative);
    }

    /** True when `--diff` / `--staged` narrowed the file set. */
    public function isFiltered(): bool
    {
        return $this->onlyFiles !== null;
    }

    /** Mark a file as inspected (used on ResultCache hits so files_read stays honest). */
    public function markSeen(string $relative): void
    {
        $this->seen[$relative] = true;
    }

    /** How many files were skipped as larger than MAX_BYTES. */
    public function largeCount(): int
    {
        return count($this->large);
    }

    /** How many unique files the checks read. */
    public function count(): int
    {
        return count($this->seen);
    }

    /**
     * Each raw line of `$files` that matches `$pattern`: [file, line number, raw text].
     *
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grep(array $files, string $pattern): array
    {
        $hits = [];
        foreach ($files as $file) {
            if (preg_match($pattern, $this->text($file)) !== 1) {
                continue;
            }
            foreach ($this->lines($file) as $i => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $hits[] = [$file, $i + 1, $line];
                }
            }
        }

        return $hits;
    }

    /**
     * Matches `$pattern` against comment-stripped PHP lines (optionally also string-stripped), returning the RAW line
     * for display. Pre-checks raw text to skip tokenization on non-matching files.
     *
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepPhp(array $files, string $pattern, bool $stripStrings = false): array
    {
        $hits = [];
        foreach ($files as $file) {
            if (preg_match($pattern, $this->text($file)) !== 1) {
                continue;
            }
            $masked = $stripStrings ? $this->phpCodeLines($file) : $this->phpLines($file);
            $raw = $this->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $hits[] = [$file, $i + 1, $raw[$i] ?? $line];
                }
            }
        }

        return $hits;
    }

    /**
     * Matches `$pattern` against Blade-comment-stripped lines, returning the RAW line for display.
     *
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepBlade(array $files, string $pattern): array
    {
        $hits = [];
        foreach ($files as $file) {
            if (preg_match($pattern, $this->text($file)) !== 1) {
                continue;
            }
            $masked = $this->bladeLines($file);
            $raw = $this->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $hits[] = [$file, $i + 1, $raw[$i] ?? $line];
                }
            }
        }

        return $hits;
    }

    /**
     * Matches `$pattern` against JS/TS/Vue/Svelte comment-stripped lines, returning the RAW line for display.
     *
     * @param  list<string>  $files
     * @return list<array{0: string, 1: int, 2: string}>
     */
    public function grepJs(array $files, string $pattern): array
    {
        $hits = [];
        foreach ($files as $file) {
            if (preg_match($pattern, $this->text($file)) !== 1) {
                continue;
            }
            $masked = $this->jsLines($file);
            $raw = $this->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $hits[] = [$file, $i + 1, $raw[$i] ?? $line];
                }
            }
        }

        return $hits;
    }

    /**
     * @param  list<string>  $dirs
     * @param  list<string>  $suffixes
     * @return list<string>
     */
    private function filterExplicitFiles(array $dirs, array $suffixes, bool $skipMinified): array
    {
        $out = [];
        foreach ($this->onlyFiles ?? [] as $relative) {
            $full = $this->base.'/'.$relative;
            if (! is_file($full) || $this->isSkippedPath($relative)) {
                continue;
            }
            $underDir = false;
            foreach ($dirs as $dir) {
                if ($dir === '' || str_starts_with($relative, rtrim($dir, '/').'/')) {
                    $underDir = true;
                    break;
                }
            }
            if (! $underDir || ! $this->hasAnySuffix($relative, $suffixes)) {
                continue;
            }
            $size = (int) @filesize($full);
            if ($size > self::MAX_BYTES) {
                $this->large[$relative] = true;

                continue;
            }
            if ($skipMinified && ($this->hasSkipSuffix($relative) || $this->looksMinified($relative, $size))) {
                continue;
            }
            $out[] = $relative;
        }
        sort($out);

        return array_values(array_unique($out));
    }

    private function isSkippedPath(string $relative): bool
    {
        foreach (SourceTree::SKIP_PREFIXES as $prefix) {
            if (str_starts_with($relative, $prefix)) {
                return true;
            }
        }
        foreach (explode('/', $relative) as $segment) {
            if (in_array($segment, SourceTree::SKIP_DIRS, true)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $suffixes */
    private function hasAnySuffix(string $relative, array $suffixes): bool
    {
        foreach ($suffixes as $suffix) {
            if (str_ends_with($relative, $suffix)) {
                return true;
            }
        }

        return false;
    }

    /** @param array<string, string> $pool */
    private function remember(array &$pool, string $key, string $value): void
    {
        $len = strlen($value);
        if ($this->cacheBytes + $len > self::MAX_CACHE_BYTES) {
            $this->texts = [];
            $this->phpTexts = [];
            $this->phpCodeTexts = [];
            $this->bladeTexts = [];
            $this->jsTexts = [];
            $this->cacheBytes = 0;
        }
        $pool[$key] = $value;
        $this->cacheBytes += $len;
    }

    private function hasSkipSuffix(string $relative): bool
    {
        $lower = strtolower($relative);
        foreach (self::SKIP_SUFFIXES as $suffix) {
            if (str_ends_with($lower, $suffix)) {
                return true;
            }
        }

        return false;
    }

    private function looksMinified(string $relative, int $size): bool
    {
        return $this->minified[$relative] ??= $this->sampleLooksMinified($relative, $size);
    }

    private function sampleLooksMinified(string $relative, int $size): bool
    {
        if ($size < 4096) {
            return false;
        }
        if (! preg_match('/\.(?:m?c?js)$/i', $relative)) {
            return false;
        }
        $sample = (string) @file_get_contents($this->base.'/'.$relative, false, null, 0, 8192);
        $newlines = substr_count($sample, "\n");

        return $newlines < 10 && strlen($sample) / max(1, $newlines) > 500;
    }
}
