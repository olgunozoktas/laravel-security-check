<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Raw SQL built from a variable: an SQL injection when the variable comes from the request. */
final class RawSql extends BaseCheck
{
    // A raw call whose first argument interpolates a variable ("... $x ..."), concatenates one ('...' . $x), or formats one via sprintf().
    private const PATTERN = '/(?:DB::raw|DB::(?:select|selectOne|scalar|insert|update|delete|statement|affectingStatement|unprepared)|->(?:where|orWhere|having|orHaving|order|orderBy|group|groupBy|select|from)Raw|->(?:query|exec))\s*\(\s*(?:"[^"]*\{?\$\w[^"]*"|[^,)]*?\.\s*\$\w|sprintf\s*\()/';

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->files->grepPhp($context->files->list(['app', 'routes', 'database'], ['.php']), self::PATTERN) as [$file, $line, $code]) {
            // Skip plain PDO/Model query() with no SQL interpolation or Eloquent ->query() (no arguments).
            if (preg_match('/->(?:query|exec)\s*\(/', $code) === 1 && preg_match('/\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WHERE|FROM|SET)\b/i', $code) !== 1) {
                continue;
            }
            $live = preg_match('/\$request\b|request\(|->input\(|->query\(|\$_(?:GET|POST|REQUEST)|\{\$this->|\.\s*\$this->/', $code) === 1;
            $out[] = $this->finding(
                $live ? Severity::High : Severity::Low,
                $live ? 'Raw SQL is built from request data (or a Livewire property that the browser writes): an SQL injection.'
                    : 'Raw SQL is built from a variable. Confirm that it never holds user input.',
                'Pass the value as a binding: whereRaw("price > ?", [$price]), DB::select("... = ?", [$id]); never put it into the SQL text.',
                $file,
                $line,
                $code,
            );
        }

        return $out;
    }
}
