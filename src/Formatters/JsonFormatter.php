<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Finding;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\SecurityStandards;

/** Machine-readable JSON report for CI pipelines and tooling. */
final class JsonFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        return (string) json_encode([
            'checks' => $report->checksCount(),
            'files_read' => $report->filesRead(),
            'large_files_skipped' => $report->largeFilesSkipped(),
            'suppressed' => $report->suppressed(),
            'baselined' => $report->baselined(),
            'stale_baseline' => $report->staleBaseline(),
            'cache' => ['hits' => $report->cacheHits(), 'misses' => $report->cacheMisses()],
            'duration_ms' => $report->durationMs(),
            'shared_ms' => $report->sharedMs(),
            'shared_files' => $report->sharedCounts(),
            'skipped' => $report->skipped(),
            'counts' => $report->counts(),
            'findings' => array_map(static function (Finding $f): array {
                $row = $f->toArray();
                $meta = SecurityStandards::forCheck($f->check);
                if ($meta !== null) {
                    $row['cwe'] = $meta['cwe'];
                    $row['owasp'] = $meta['owasp'];
                }

                return $row;
            }, $report->findings()),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    }
}
