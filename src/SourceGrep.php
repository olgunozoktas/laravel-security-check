<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/** Line matches over the views of `SourceViews`: each hit as [file, line number, RAW line text]. `SourceFiles` reaches it. */
final class SourceGrep
{
    public function __construct(private readonly SourceViews $views) {}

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
            if (preg_match($pattern, $this->views->text($file)) !== 1) {
                continue;
            }
            foreach ($this->views->lines($file) as $i => $line) {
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
            if (preg_match($pattern, $this->views->text($file)) !== 1) {
                continue;
            }
            $masked = $stripStrings ? $this->views->phpCodeLines($file) : $this->views->phpLines($file);
            $raw = $this->views->lines($file);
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
            if (preg_match($pattern, $this->views->text($file)) !== 1) {
                continue;
            }
            $masked = $this->views->bladeLines($file);
            $raw = $this->views->lines($file);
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
            if (preg_match($pattern, $this->views->text($file)) !== 1) {
                continue;
            }
            $masked = $this->views->jsLines($file);
            $raw = $this->views->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match($pattern, $line) === 1) {
                    $hits[] = [$file, $i + 1, $raw[$i] ?? $line];
                }
            }
        }

        return $hits;
    }
}
