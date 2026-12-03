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
    private const REGEX_PREV_KEYWORDS = [
        'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete',
        'new', 'yield', 'await', 'else', 'do', 'export', 'default',
    ];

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
                static fn (array $m): string => $m[1].self::lexJs($m[2])[0].$m[3],
                $source,
            );
        }

        return self::lexJs($source)[0];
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

        return self::lexJs($source)[1];
    }

    private static function maskPhp(string $source, bool $stripStrings): string
    {
        if (! str_contains($source, '<?')) {
            return $source;
        }
        $tokens = @token_get_all($source);
        $out = '';
        $inNowdoc = false;

        foreach ($tokens as $token) {
            if (! is_array($token)) {
                $out .= $token;

                continue;
            }
            [$id, $text] = $token;
            if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
                $out .= self::blank($text);

                continue;
            }
            if ($stripStrings && $id === T_START_HEREDOC) {
                $inNowdoc = str_contains($text, "'");
                $out .= $text;

                continue;
            }
            if ($stripStrings && $id === T_END_HEREDOC) {
                $inNowdoc = false;
                $out .= $text;

                continue;
            }
            if ($stripStrings && $inNowdoc && $id === T_ENCAPSED_AND_WHITESPACE) {
                $out .= self::blank($text);

                continue;
            }
            if ($stripStrings && $id === T_CONSTANT_ENCAPSED_STRING) {
                $out .= self::blankStringInterior($text);

                continue;
            }
            $out .= $text;
        }

        return $out;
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
                foreach (self::lexJs($s[1][0])[1] as $relLine => $comment) {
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
                foreach (self::lexJs($s[1][0])[1] as $relLine => $comment) {
                    $ln = $baseLine + $relLine;
                    $map[$ln] = ($map[$ln] ?? '').' '.$comment;
                }
            }
        }

        return $map;
    }

    /**
     * Single-pass JS/TS/JSX/TSX comment stripper & extractor.
     *
     * @return array{0: string, 1: array<int, string>}
     */
    private static function lexJs(string $source): array
    {
        $len = strlen($source);
        $out = '';
        $comments = [];
        $line = 1;
        $i = 0;
        $prevChar = '';
        $prevWord = '';
        $templateExprDepth = [];

        while ($i < $len) {
            $ch = $source[$i];
            $next = $i + 1 < $len ? $source[$i + 1] : '';

            // Single-line comment // ... (skip protocol slashes like http:// in JSX text)
            if ($ch === '/' && $next === '/' && ($i === 0 || $source[$i - 1] !== ':')) {
                $start = $i;
                while ($i < $len && $source[$i] !== "\n") {
                    $i++;
                }
                $comment = substr($source, $start, $i - $start);
                $comments[$line] = ($comments[$line] ?? '').' '.$comment;
                $out .= str_repeat(' ', strlen($comment));

                continue;
            }

            // Block comment /* ... */
            if ($ch === '/' && $next === '*') {
                $start = $i;
                $startLine = $line;
                $i += 2;
                while ($i < $len) {
                    if ($source[$i] === "\n") {
                        $line++;
                    }
                    if ($source[$i] === '*' && $i + 1 < $len && $source[$i + 1] === '/') {
                        $i += 2;
                        break;
                    }
                    $i++;
                }
                $comment = substr($source, $start, $i - $start);
                foreach (explode("\n", $comment) as $offset => $part) {
                    $ln = $startLine + $offset;
                    $comments[$ln] = ($comments[$ln] ?? '').' '.$part;
                }
                $out .= self::blank($comment);

                continue;
            }

            // Single or double quoted string
            if ($ch === "'" || $ch === '"') {
                $quote = $ch;
                $start = $i;
                $i++;
                while ($i < $len) {
                    $c = $source[$i];
                    if ($c === "\n") {
                        $line++;
                    }
                    if ($c === '\\' && $i + 1 < $len) {
                        if ($source[$i + 1] === "\n") {
                            $line++;
                        }
                        $i += 2;

                        continue;
                    }
                    $i++;
                    if ($c === $quote) {
                        break;
                    }
                }
                $out .= substr($source, $start, $i - $start);
                $prevChar = $quote;
                $prevWord = '';

                continue;
            }

            // Template literal `...` (with nested ${...} expressions)
            if ($ch === '`') {
                $out .= '`';
                $i++;
                while ($i < $len) {
                    $c = $source[$i];
                    if ($c === "\n") {
                        $line++;
                    }
                    if ($c === '\\' && $i + 1 < $len) {
                        if ($source[$i + 1] === "\n") {
                            $line++;
                        }
                        $out .= $c.$source[$i + 1];
                        $i += 2;

                        continue;
                    }
                    if ($c === '$' && $i + 1 < $len && $source[$i + 1] === '{') {
                        $out .= '${';
                        $i += 2;
                        $templateExprDepth[] = 0;
                        $prevChar = '{';
                        $prevWord = '';
                        break;
                    }
                    $out .= $c;
                    $i++;
                    if ($c === '`') {
                        $prevChar = '`';
                        $prevWord = '';
                        break;
                    }
                }

                continue;
            }

            // Closing brace that returns into an active template literal
            if ($ch === '}' && $templateExprDepth !== []) {
                $top = count($templateExprDepth) - 1;
                if ($templateExprDepth[$top] === 0) {
                    array_pop($templateExprDepth);
                    $out .= '}';
                    $i++;
                    while ($i < $len) {
                        $c = $source[$i];
                        if ($c === "\n") {
                            $line++;
                        }
                        if ($c === '\\' && $i + 1 < $len) {
                            if ($source[$i + 1] === "\n") {
                                $line++;
                            }
                            $out .= $c.$source[$i + 1];
                            $i += 2;

                            continue;
                        }
                        if ($c === '$' && $i + 1 < $len && $source[$i + 1] === '{') {
                            $out .= '${';
                            $i += 2;
                            $templateExprDepth[] = 0;
                            $prevChar = '{';
                            $prevWord = '';
                            break;
                        }
                        $out .= $c;
                        $i++;
                        if ($c === '`') {
                            $prevChar = '`';
                            $prevWord = '';
                            break;
                        }
                    }

                    continue;
                }
                $templateExprDepth[$top]--;
            } elseif ($ch === '{' && $templateExprDepth !== []) {
                $templateExprDepth[count($templateExprDepth) - 1]++;
            }

            // Regex literal /.../flags when `/` is in expression-start position
            if ($ch === '/' && $next !== '/' && $next !== '*' && self::canStartRegex($prevChar, $prevWord)) {
                $start = $i;
                $i++;
                $inClass = false;
                $closed = false;
                while ($i < $len) {
                    $c = $source[$i];
                    if ($c === "\n") {
                        break;
                    }
                    if ($c === '\\' && $i + 1 < $len && $source[$i + 1] !== "\n") {
                        $i += 2;

                        continue;
                    }
                    if ($c === '[') {
                        $inClass = true;
                    } elseif ($c === ']') {
                        $inClass = false;
                    } elseif ($c === '/' && ! $inClass) {
                        $i++;
                        $closed = true;
                        break;
                    }
                    $i++;
                }
                if ($closed) {
                    $out .= substr($source, $start, $i - $start);
                    $prevChar = '/';
                    $prevWord = '';

                    continue;
                }
                // Not a regex (e.g., JSX closing tag `</div>`): backtrack and emit `/` normally.
                $i = $start;
            }

            // Track identifier word for regex-start heuristic
            if (ctype_alpha($ch) || $ch === '_' || $ch === '$') {
                $start = $i;
                while ($i < $len && (ctype_alnum($source[$i]) || $source[$i] === '_' || $source[$i] === '$')) {
                    $i++;
                }
                $word = substr($source, $start, $i - $start);
                $out .= $word;
                $prevWord = $word;
                $prevChar = $word[strlen($word) - 1];

                continue;
            }

            if ($ch === "\n") {
                $line++;
            } elseif (! ctype_space($ch)) {
                $prevChar = $ch;
                $prevWord = '';
            }
            $out .= $ch;
            $i++;
        }

        return [$out, $comments];
    }

    private static function canStartRegex(string $prevChar, string $prevWord): bool
    {
        if ($prevWord !== '') {
            return in_array($prevWord, self::REGEX_PREV_KEYWORDS, true);
        }

        return $prevChar === '' || str_contains('([,{,;=,:?!&|^~+-*%<>', $prevChar);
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
