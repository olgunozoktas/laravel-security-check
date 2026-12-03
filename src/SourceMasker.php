<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Strips comments (and optionally plain string literals) from PHP, Blade and JS/TS/Vue/Svelte source while keeping
 * every newline in place so reported line numbers stay exact. Also extracts real comment text per line so inline
 * `security-check:ignore` directives only work in real comments and never inside string literals.
 */
final class SourceMasker
{
    /** Replace PHP comments (`//`, `#`, `/* ... *\/`, PHPDoc) with spaces, preserving newlines. */
    public static function stripPhpComments(string $source): string
    {
        if (! str_contains($source, '//') && ! str_contains($source, '/*') && ! str_contains($source, '#')) {
            return $source;
        }

        return self::maskPhp($source, false);
    }

    /** Replace PHP comments AND the interior of plain quoted strings / nowdocs with spaces, preserving quotes and newlines. */
    public static function stripPhpCommentsAndStrings(string $source): string
    {
        return self::maskPhp($source, true);
    }

    /** Replace Blade comments (`{{-- ... --}}`) with spaces, preserving newlines. */
    public static function stripBladeComments(string $source): string
    {
        if (! str_contains($source, '{{--')) {
            return $source;
        }

        return (string) preg_replace_callback('/\{\{--.*?--\}\}/s', static fn (array $m): string => self::blank($m[0]), $source);
    }

    /**
     * Replace JS/TS/JSX/TSX/Vue/Svelte comments with spaces while preserving strings, template literals, regex
     * literals and newlines. For `.vue` and `.svelte` files, strips `<!-- ... -->` everywhere and JS comments inside
     * `<script>` blocks.
     */
    public static function stripJsComments(string $source, bool $sfc = false): string
    {
        if ($sfc) {
            $source = (string) preg_replace_callback('/<!--.*?-->/s', static fn (array $m): string => self::blank($m[0]), $source);

            return (string) preg_replace_callback(
                '/(<script\b[^>]*>)(.*?)(<\/script>)/is',
                static fn (array $m): string => $m[1].JsLexer::lex($m[2])[0].$m[3],
                $source,
            );
        }

        return JsLexer::lex($source)[0];
    }

    /**
     * Extract ONLY real comment text per 1-based line number for inline `security-check:ignore` verification.
     *
     * @return array<int, string>
     */
    public static function commentsByLine(string $relative, string $source): array
    {
        if (str_ends_with($relative, '.blade.php')) {
            return self::bladeCommentsByLine($source);
        }
        if (str_ends_with($relative, '.php')) {
            return self::phpCommentsByLine($source);
        }
        if (str_ends_with($relative, '.vue') || str_ends_with($relative, '.svelte')) {
            return self::sfcCommentsByLine($source);
        }

        return JsLexer::lex($source)[1];
    }

    private static function maskPhp(string $source, bool $stripStrings): string
    {
        return self::scanPhp($source)[$stripStrings ? 1 : 0];
    }

    /**
     * One tokenizer pass over a PHP source: [comments stripped, comments and plain strings stripped, 1-based lines of
     * backtick shell expressions that contain a variable]. Callers that need more than one view pay for one pass.
     *
     * @return array{0: string, 1: string, 2: list<int>}
     */
    public static function scanPhp(string $source): array
    {
        if (! str_contains($source, '<?')) {
            return [$source, $source, []];
        }
        $comments = '';
        $code = '';
        $inNowdoc = false;
        $backtickLines = [];
        $inBacktick = false;
        $backtickStart = 0;
        $backtickVar = false;
        $currentLine = 1;

        foreach (@token_get_all($source) as $token) {
            if (! is_array($token)) {
                if ($token === '`') {
                    if (! $inBacktick) {
                        $inBacktick = true;
                        $backtickStart = $currentLine;
                        $backtickVar = false;
                    } else {
                        if ($backtickVar) {
                            $backtickLines[$backtickStart] = $backtickStart;
                        }
                        $inBacktick = false;
                    }
                }
                $comments .= $token;
                $code .= $token;

                continue;
            }
            [$id, $text, $line] = $token;
            $currentLine = $line + substr_count($text, "\n");
            if ($inBacktick && $id === T_VARIABLE) {
                $backtickVar = true;
            }
            if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
                $blank = self::blank($text);
                $comments .= $blank;
                $code .= $blank;

                continue;
            }
            $comments .= $text;
            if ($id === T_START_HEREDOC) {
                $inNowdoc = str_contains($text, "'");
                $code .= $text;
            } elseif ($id === T_END_HEREDOC) {
                $inNowdoc = false;
                $code .= $text;
            } elseif ($inNowdoc && $id === T_ENCAPSED_AND_WHITESPACE) {
                $code .= self::blank($text);
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
                $code .= self::blankStringInterior($text);
            } else {
                $code .= $text;
            }
        }

        return [$comments, $code, array_values($backtickLines)];
    }

    /** @return array<int, string> */
    private static function phpCommentsByLine(string $source): array
    {
        if (! str_contains($source, '<?')) {
            return [];
        }
        $map = [];
        foreach (@token_get_all($source) as $token) {
            if (! is_array($token)) {
                continue;
            }
            [$id, $text, $line] = $token;
            if ($id !== T_COMMENT && $id !== T_DOC_COMMENT) {
                continue;
            }
            foreach (explode("\n", $text) as $offset => $part) {
                $ln = $line + $offset;
                $map[$ln] = ($map[$ln] ?? '').' '.$part;
            }
        }

        return $map;
    }

    /** @return array<int, string> */
    private static function bladeCommentsByLine(string $source): array
    {
        $map = [];
        foreach (['/\{\{--(.*?)--\}\}/s', '/<!--(.*?)-->/s'] as $rx) {
            if (preg_match_all($rx, $source, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
                foreach ($matches as $m) {
                    $startLine = substr_count($source, "\n", 0, (int) $m[0][1]) + 1;
                    foreach (explode("\n", $m[1][0]) as $offset => $part) {
                        $ln = $startLine + $offset;
                        $map[$ln] = ($map[$ln] ?? '').' '.$part;
                    }
                }
            }
        }
        // Also collect real JS comments inside <script> blocks in Blade views.
        if (preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $source, $scripts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($scripts as $s) {
                $baseLine = substr_count($source, "\n", 0, (int) $s[1][1]);
                foreach (JsLexer::lex($s[1][0])[1] as $relLine => $comment) {
                    $ln = $baseLine + $relLine;
                    $map[$ln] = ($map[$ln] ?? '').' '.$comment;
                }
            }
        }
        // And PHP comments inside <?php blocks in Blade/Volt views.
        foreach (self::phpCommentsByLine($source) as $ln => $comment) {
            $map[$ln] = ($map[$ln] ?? '').' '.$comment;
        }

        return $map;
    }

    /** @return array<int, string> */
    private static function sfcCommentsByLine(string $source): array
    {
        $map = [];
        if (preg_match_all('/<!--(.*?)-->/s', $source, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches as $m) {
                $startLine = substr_count($source, "\n", 0, (int) $m[0][1]) + 1;
                foreach (explode("\n", $m[1][0]) as $offset => $part) {
                    $ln = $startLine + $offset;
                    $map[$ln] = ($map[$ln] ?? '').' '.$part;
                }
            }
        }
        if (preg_match_all('/<script\b[^>]*>(.*?)<\/script>/is', $source, $scripts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($scripts as $s) {
                $baseLine = substr_count($source, "\n", 0, (int) $s[1][1]);
                foreach (JsLexer::lex($s[1][0])[1] as $relLine => $comment) {
                    $ln = $baseLine + $relLine;
                    $map[$ln] = ($map[$ln] ?? '').' '.$comment;
                }
            }
        }

        return $map;
    }

    private static function blank(string $text): string
    {
        return (string) preg_replace('/[^\n]/', ' ', $text);
    }

    private static function blankStringInterior(string $text): string
    {
        $prefix = str_starts_with($text, 'b') || str_starts_with($text, 'B') ? substr($text, 0, 2) : $text[0];
        $quote = $prefix[strlen($prefix) - 1];
        $inner = substr($text, strlen($prefix), -1);

        return $prefix.self::blank($inner).$quote;
    }
}
