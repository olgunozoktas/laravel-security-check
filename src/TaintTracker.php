<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Fast intra-method taint tracker for PHP code (1-to-2 hop variable flow).
 *
 * Tracks variables assigned from HTTP request sources (`$request->input(...)`, `request(...)`, `$_GET`, `$_POST`,
 * `$_REQUEST`, `$_COOKIE`) within each function/method scope and clears taint when a variable is constrained via an
 * allow-list (`match`, `in_array`) or sanitizer (`basename`, `realpath`, `(int)`, `intval`, `validated()`, `enum()`,
 * `escapeshellarg()`), or by a URL of the app's own router (`route()`, `action()`, `URL::signedRoute()`).
 */
final class TaintTracker
{
    private const SOURCE = '/(?:\$request->(?:input|query|post|get|string|header|cookie|route|all|only|except)\s*\(|\$request->(?!user\b|validated\b|safe\b|integer\b|float\b|boolean\b|enum\b|ip\b|ips\b|method\b|isMethod\b|has\b|filled\b|missing\b|file\b|hasFile\b|session\b|routeIs\b|fullUrl\b|url\b|path\b)[a-zA-Z_]\w*\b(?!\s*\()|\brequest\s*\(\s*[\'"]|\brequest\s*\(\s*\)\s*->|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[)/';

    private const SANITIZER = '/\b(?:match\s*\(|basename\s*\(|realpath\s*\(|intval\s*\(|floatval\s*\(|boolval\s*\(|filter_var\s*\(|escapeshellarg\s*\(|escapeshellcmd\s*\(|Str::slug\s*\(|Str::uuid\s*\(|Hash::make\s*\(|bcrypt\s*\(|preg_replace\s*\(|->validated\s*\(|->safe\s*\(|->integer\s*\(|->float\s*\(|->boolean\b|->enum\s*\()|\(\s*(?:int|integer|float|double|bool|boolean)\s*\)/i';

    /** A URL that the app's own router builds: route parameters are encoded into its path, so the host stays the app's. */
    private const OWN_ROUTE = '/^\s*(?:route|to_route|action|url\s*\(\s*\)\s*->\s*route|URL::(?:route|signedRoute|temporarySignedRoute|action))\s*\(/';

    private const TERNARY_LITERAL = '/\?\s*[\'"][^\'"]*[\'"]\s*:\s*[\'"][^\'"]*[\'"]\s*;?\s*$/';

    /**
     * Computes the set of tainted `$var` names active at the start of each 0-based line index.
     *
     * @param  list<string>  $phpLines  comment-stripped PHP lines
     * @return array<int, array<string, true>>
     */
    public static function taintMap(array $phpLines): array
    {
        $map = [];
        /** @var array<string, true> $tainted */
        $tainted = [];

        foreach ($phpLines as $i => $line) {
            if (preg_match('/^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s+\w+\s*\(/', $line) === 1) {
                $tainted = [];
            }

            // Clear taint when a variable is validated by an allow-list guard (`in_array($x, ...)`, `preg_match(..., $x)`),
            // including inline same-line guards such as `preg_match('~^/(?!/)~', $next) ? redirect()->to($next) : ...`.
            if ($tainted !== [] && preg_match('/\b(?:in_array|array_key_exists)\s*\(\s*(\$[a-zA-Z_]\w*)/', $line, $gm) === 1) {
                unset($tainted[$gm[1]]);
            }
            if ($tainted !== [] && preg_match('/\bpreg_match\s*\([^,]+,\s*(\$[a-zA-Z_]\w*)/', $line, $gm) === 1) {
                unset($tainted[$gm[1]]);
            }

            // Record active tainted vars BEFORE evaluating assignments on this line (so sinks on this line see prior taint).
            $map[$i] = $tainted;

            // Track simple scalar assignments: `$var = <rhs>;`
            if (preg_match('/^\s*(\$[a-zA-Z_]\w*)\s*=(?!=|>)\s*(.+)$/', $line, $m) === 1) {
                $var = $m[1];
                $rhs = $m[2];

                if (preg_match(self::SANITIZER, $rhs) === 1 || preg_match(self::TERNARY_LITERAL, $rhs) === 1 || self::isOwnRouteOnly($rhs)) {
                    unset($tainted[$var]);

                    continue;
                }
                if (preg_match(self::SOURCE, $rhs) === 1 || self::containsAnyVar($rhs, $tainted)) {
                    $tainted[$var] = true;
                } else {
                    unset($tainted[$var]);
                }
            }
        }

        return $map;
    }

    /**
     * True when the whole right side is one call of the app's router (`route('x', $id);`): nothing is joined to it,
     * so `route('x').$next` or `route('x') ?? $next` stays tainted.
     */
    private static function isOwnRouteOnly(string $rhs): bool
    {
        if (preg_match(self::OWN_ROUTE, $rhs, $m) !== 1) {
            return false;
        }
        $depth = 0;
        $quote = '';
        $len = strlen($rhs);
        for ($p = strlen($m[0]) - 1; $p < $len; $p++) {
            $c = $rhs[$p];
            if ($quote !== '') {
                if ($c === '\\') {
                    $p++;
                } elseif ($c === $quote) {
                    $quote = '';
                }
            } elseif ($c === '"' || $c === "'") {
                $quote = $c;
            } elseif ($c === '(') {
                $depth++;
            } elseif ($c === ')' && --$depth === 0) {
                return preg_match('/^\s*;?\s*$/', substr($rhs, $p + 1)) === 1;
            }
        }

        return false;
    }

    /**
     * True when `$expr` references any variable present in `$tainted`.
     *
     * @param  array<string, true>  $tainted
     */
    public static function containsAnyVar(string $expr, array $tainted): bool
    {
        if ($tainted === [] || ! str_contains($expr, '$')) {
            return false;
        }
        if (preg_match_all('/\$[a-zA-Z_]\w*/', $expr, $m) === 0) {
            return false;
        }
        foreach ($m[0] as $var) {
            if (isset($tainted[$var])) {
                return true;
            }
        }

        return false;
    }
}
