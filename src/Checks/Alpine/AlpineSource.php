<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

/**
 * The attribute rules of the alpinejs-security skill's reviewer (`bin/review-security.py`), ported as they are: which
 * attributes Alpine compiles, which server interpolations it sees, and the helpers that separate Blade component PHP
 * props (`<x-button :action="[...]">`) from Alpine expressions.
 */
final class AlpineSource
{
    /** A server-template interpolation of any common engine. */
    public const INTERP = '(?:\{\{(?!--).*?\}\}|\{!!.*?!!\}|<\?=.*?\?>)';

    /** Alpine attributes whose value Alpine COMPILES as JavaScript (seam B). */
    public const EXPR_ATTRS = 'x-data|x-init|x-effect|x-show|x-if|x-for|x-text|x-model|x-modelable|x-id|x-teleport|x-on:[\w.\-]+|@[\w.\-]+|x-bind:[\w.\-]+|:[\w.\-]+';

    private const MAGICS = ['$el', '$refs', '$store', '$watch', '$dispatch', '$nextTick', '$id', '$root', '$data', '$persist', '$queryString', '$wire'];

    /** True when an attribute's value is PHP (a Blade component binding) rather than an Alpine expression. */
    public static function looksLikePhp(string $fragment): bool
    {
        if (preg_match('/->|::|\b(?:__|e|route|url|asset|trans|config)\s*\(/', $fragment) === 1) {
            return true;
        }
        if (preg_match('/=\s*["\']\s*(?P<head>[^\s"\']{0,40})/', $fragment, $m) !== 1) {
            return false;
        }

        return preg_match('/^\$\w+/', $m['head'], $d) === 1 && ! in_array($d[0], self::MAGICS, true);
    }

    /** True when the value is already encoded for JavaScript. */
    public static function encoded(string $fragment): bool
    {
        return preg_match('/@js\s*\(|Js::from|json_encode|\|\s*json|@json\b/', $fragment) === 1;
    }

    /**
     * True when the attribute at `$attrOffset` sits inside a Blade or Livewire component opening tag (`<x-...>` or
     * `<livewire:...>`), where `:prop` is a PHP prop binding rather than an Alpine `x-bind`.
     */
    public static function isComponentTag(string $text, int $attrOffset): bool
    {
        $limit = max(0, $attrOffset - 2000);
        $quote = null;
        $paren = 0;

        for ($pos = $attrOffset - 1; $pos >= $limit; $pos--) {
            $ch = $text[$pos];
            if ($quote !== null) {
                if ($ch === $quote && ($pos === 0 || $text[$pos - 1] !== '\\')) {
                    $quote = null;
                }

                continue;
            }
            if ($ch === '"' || $ch === "'") {
                $quote = $ch;

                continue;
            }
            if ($ch === ')') {
                $paren++;

                continue;
            }
            if ($ch === '(' && $paren > 0) {
                $paren--;

                continue;
            }
            if ($paren > 0) {
                continue;
            }
            if ($ch === '>') {
                $prev = $pos > 0 ? $text[$pos - 1] : '';
                if ($prev !== '-' && $prev !== '=') {
                    return false;
                }

                continue;
            }
            if ($ch === '<') {
                return preg_match('/^<(?:x-|livewire:)/i', substr($text, $pos, 16)) === 1;
            }
        }

        return false;
    }

    /** True when `$expr` is a single call wrapped in one of the configured safe URL sanitizer functions. */
    public static function wrappedInSafeFunction(string $expr, array $functions): bool
    {
        $expr = trim($expr);
        if ($expr === '' || $functions === []) {
            return false;
        }
        foreach ($functions as $fn) {
            $fn = trim((string) $fn);
            if ($fn === '') {
                continue;
            }
            $prefixRx = '/^(?:(?:this|\$store\.[\w.]+)\.)?'.preg_quote($fn, '/').'\s*\(/';
            if (preg_match($prefixRx, $expr, $m) !== 1 || ! str_ends_with($expr, ')')) {
                continue;
            }
            // Confirm the opening `(` of the function matches the final `)` (no trailing `+ evil`).
            $depth = 0;
            $inQuote = null;
            $len = strlen($expr);
            $matchedAtEnd = false;
            for ($i = strlen($m[0]) - 1; $i < $len; $i++) {
                $c = $expr[$i];
                if ($inQuote !== null) {
                    if ($c === $inQuote && ($i === 0 || $expr[$i - 1] !== '\\')) {
                        $inQuote = null;
                    }

                    continue;
                }
                if ($c === "'" || $c === '"' || $c === '`') {
                    $inQuote = $c;

                    continue;
                }
                if ($c === '(') {
                    $depth++;
                } elseif ($c === ')') {
                    $depth--;
                    if ($depth === 0) {
                        $matchedAtEnd = ($i === $len - 1);
                        break;
                    }
                }
            }
            if ($matchedAtEnd) {
                return true;
            }
        }

        return false;
    }
}
