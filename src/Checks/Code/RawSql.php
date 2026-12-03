<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Raw SQL built from a variable (direct request or 1-hop tainted variable): SQL injection when tainted. */
final class RawSql extends BaseFileCheck
{
    private const PATTERN = '/(?:DB::raw|DB::(?:select|selectOne|scalar|insert|update|delete|statement|affectingStatement|unprepared)|->(?:where|orWhere|having|orHaving|order|orderBy|group|groupBy|select|from)Raw|->(?:query|exec))\s*\(\s*(?:"[^"]*\{?\$\w[^"]*"|[^,)]*?\.\s*\$\w|sprintf\s*\()/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes', 'database'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match(self::PATTERN, $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($masked as $i => $line) {
            if (preg_match(self::PATTERN, $line) !== 1) {
                continue;
            }
            $code = $raw[$i] ?? $line;
            if (preg_match('/->(?:query|exec)\s*\(/', $line) === 1 && preg_match('/\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WHERE|FROM|SET)\b/i', $line) !== 1) {
                continue;
            }
            $live = preg_match('/\$request\b|request\(|->input\(|->query\(|\$_(?:GET|POST|REQUEST)|\{\$this->|\.\s*\$this->/', $line) === 1
                || TaintTracker::containsAnyVar($line, $taint[$i] ?? []);
            $out[] = $this->finding(
                $live ? Severity::High : Severity::Low,
                $live ? 'Raw SQL is built from request data (or a tainted / Livewire property): an SQL injection.'
                    : 'Raw SQL is built from a variable. Confirm that it never holds user input.',
                'Pass the value as a binding: whereRaw("price > ?", [$price]), DB::select("... = ?", [$id]); never put it into the SQL text.',
                $file,
                $i + 1,
                $code,
            );
        }

        return $out;
    }
}
