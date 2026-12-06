<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * The views of one source file, read lazily: raw, comment-stripped PHP, comment-and-string-stripped PHP, Blade, JS,
 * the backtick shell lines, the taint map and the comments. A bounded memory cache holds the texts, and single-file hot
 * caches hold the lines while the Visitor pass runs every check on one file. `SourceFiles` reaches it.
 */
final class SourceViews
{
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

    /** Nanoseconds of shared work that the first check to ask for a view pays: file reads. */
    private int $readNs = 0;

    /** Nanoseconds of shared work: the PHP tokenizer pass, the Blade and JS comment masks, the taint map, the comments. */
    private int $tokenizerNs = 0;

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

    /** @var array<string, list<int>> */
    private array $backtickLines = [];

    public function __construct(private readonly string $base) {}

    public function text(string $relative): string
    {
        $this->seen[$relative] = true;
        if (isset($this->texts[$relative])) {
            return $this->texts[$relative];
        }
        $t0 = hrtime(true);
        $content = (string) @file_get_contents($this->base.'/'.$relative);
        $this->readNs += hrtime(true) - $t0;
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

        $lines = $this->phpLines($relative);
        $t0 = hrtime(true);
        $this->lastTaintMap = TaintTracker::taintMap($lines);
        $this->tokenizerNs += hrtime(true) - $t0;

        return $this->lastTaintMap;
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
        $text = $this->text($relative);
        $t0 = hrtime(true);
        $views = SourceMasker::scanPhp($text);
        $this->tokenizerNs += hrtime(true) - $t0;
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
        $text = $this->text($relative);
        $t0 = hrtime(true);
        $masked = SourceMasker::stripBladeComments($text);
        $this->tokenizerNs += hrtime(true) - $t0;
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
        $text = $this->text($relative);
        $t0 = hrtime(true);
        $masked = SourceMasker::stripJsComments($text, $sfc);
        $this->tokenizerNs += hrtime(true) - $t0;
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
        if (isset($this->comments[$relative])) {
            return $this->comments[$relative];
        }
        $text = $this->text($relative);
        $t0 = hrtime(true);
        $this->comments[$relative] = SourceMasker::commentsByLine($relative, $text);
        $this->tokenizerNs += hrtime(true) - $t0;

        return $this->comments[$relative];
    }

    /** All shared nanoseconds so far (reads + tokenizer): `CheckRegistry` subtracts their growth from a check's time. */
    public function sharedNs(): int
    {
        return $this->readNs + $this->tokenizerNs;
    }

    /** @return array{reads: int, tokenizer: int} shared nanoseconds so far, by kind */
    public function sharedTimes(): array
    {
        return ['reads' => $this->readNs, 'tokenizer' => $this->tokenizerNs];
    }

    /** Mark a file as inspected (used on ResultCache hits so files_read stays honest). */
    public function markSeen(string $relative): void
    {
        $this->seen[$relative] = true;
    }

    /** How many unique files the checks read. */
    public function count(): int
    {
        return count($this->seen);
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
}
