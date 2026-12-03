<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/** Single-pass JS/TS/JSX/TSX lexer: strips comments (keeping strings, template and regex literals and newlines) and returns the real comment text per line. */
final class JsLexer
{
    private const REGEX_PREV_KEYWORDS = [
        'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete',
        'new', 'yield', 'await', 'else', 'do', 'export', 'default',
    ];

    /** The characters that the main loop treats in a special way; every other character is copied as it is. */
    private const SPECIAL = "/'\"`{}";

    /**
     * Single-pass JS/TS/JSX/TSX comment stripper & extractor.
     *
     * @return array{0: string, 1: array<int, string>}
     */
    public static function lex(string $source): array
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
            // Fast path: a run without any character that starts a comment, a string, a template or a regex, or that
            // moves a template expression, is copied in one step. Only its last token sets the regex-start state.
            $span = strcspn($source, self::SPECIAL, $i);
            if ($span > 0) {
                $chunk = substr($source, $i, $span);
                $out .= $chunk;
                $line += substr_count($chunk, "\n");
                $i += $span;
                [$prevChar, $prevWord] = self::stateAfter($chunk, $prevChar, $prevWord);

                continue;
            }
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

    /**
     * The regex-start state after a plain run, the same as the character loop gives: spaces change nothing; a word
     * (a letter, `_` or `$`, then letters, digits, `_` or `$`) sets both values; any other character clears the word.
     *
     * @return array{0: string, 1: string}
     */
    private static function stateAfter(string $chunk, string $prevChar, string $prevWord): array
    {
        $end = strlen(rtrim($chunk, " \t\n\r\x0B\x0C")) - 1;
        if ($end < 0) {
            return [$prevChar, $prevWord];
        }
        $last = $chunk[$end];
        if (! self::isWordChar($last)) {
            return [$last, ''];
        }
        $start = $end;
        while ($start > 0 && self::isWordChar($chunk[$start - 1])) {
            $start--;
        }
        while ($start <= $end && ! ctype_alpha($chunk[$start]) && $chunk[$start] !== '_' && $chunk[$start] !== '$') {
            $start++;
        }
        if ($start > $end) {
            return [$last, ''];
        }

        return [$last, substr($chunk, $start, $end - $start + 1)];
    }

    private static function isWordChar(string $c): bool
    {
        return ctype_alnum($c) || $c === '_' || $c === '$';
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
}
