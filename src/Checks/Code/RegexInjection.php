<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** A regular expression pattern built from request data without preg_quote() (ReDoS and pattern injection). */
final class RegexInjection extends BaseFileCheck
{
    /** The functions whose FIRST argument is a pattern. */
    private const CALL = '/(?<![\w>:$])(?:preg_(?:match_all|match|replace_callback|replace|split|grep|filter)|Str::(?:matchAll|match|isMatch|replaceMatches))\s*\(/';

    private const REQUEST = '/\$request\b|\brequest\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $text = $context->files->text($file);
        if (! str_contains($text, 'preg_') && ! str_contains($text, 'Str::')) {
            return [];
        }
        $lines = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = null;
        $out = [];

        foreach ($lines as $i => $line) {
            if (preg_match_all(self::CALL, $line, $calls, PREG_OFFSET_CAPTURE) === 0) {
                continue;
            }
            foreach ($calls[0] as [$call, $offset]) {
                // A single-quoted literal holds no variable: `'/^\$\d+$/'` is a fixed pattern.
                $pattern = (string) preg_replace("/'(?:[^'\\\\]|\\\\.)*'/s", "''", self::firstArgument(substr($line, $offset + strlen($call))));
                if (! str_contains($pattern, '$') && ! str_contains($pattern, 'request(')) {
                    continue;
                }
                if (str_contains($pattern, 'preg_quote(')) {
                    continue;
                }
                if (preg_match(self::REQUEST, $pattern) !== 1 && ! self::hasUnquotedTaint($pattern, ($taint ??= $context->files->phpTaint($file))[$i] ?? [], $lines, $i)) {
                    continue;
                }
                $out[] = $this->finding(
                    Severity::Medium,
                    'A regular expression pattern holds request data without preg_quote(): a crafted pattern can hang the worker (ReDoS) or change what the pattern matches.',
                    'Escape the input with preg_quote($input, \'/\') before it goes into the pattern, or use str_contains() / Str::contains() for a plain text search.',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
                break;
            }
        }

        return $out;
    }

    /**
     * True when the pattern holds a tainted variable that no `$var = preg_quote(...)` line above has escaped.
     *
     * @param  array<string, true>  $tainted
     * @param  list<string>  $lines
     */
    private static function hasUnquotedTaint(string $pattern, array $tainted, array $lines, int $i): bool
    {
        if ($tainted === [] || preg_match_all('/\$[a-zA-Z_]\w*/', $pattern, $m) === 0) {
            return false;
        }
        $above = implode("\n", array_slice($lines, max(0, $i - 30), min(30, $i)));
        foreach (array_unique($m[0]) as $var) {
            if (isset($tainted[$var]) && preg_match('/'.preg_quote($var, '/').'\s*=\s*preg_quote\s*\(/', $above) !== 1) {
                return true;
            }
        }

        return false;
    }

    /** The text of the first argument of a call whose `(` was just read: up to the first top-level `,` or `)`. */
    private static function firstArgument(string $rest): string
    {
        $depth = 0;
        $quote = '';
        $len = strlen($rest);
        for ($p = 0; $p < $len; $p++) {
            $c = $rest[$p];
            if ($quote !== '') {
                if ($c === '\\') {
                    $p++;
                } elseif ($c === $quote) {
                    $quote = '';
                }
            } elseif ($c === '"' || $c === "'") {
                $quote = $c;
            } elseif ($c === '(' || $c === '[') {
                $depth++;
            } elseif (($c === ')' || $c === ']') && $depth-- === 0) {
                return substr($rest, 0, $p);
            } elseif ($c === ',' && $depth === 0) {
                return substr($rest, 0, $p);
            }
        }

        return $rest;
    }
}
