<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Finding;
use Olgun\SecurityCheck\Report;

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
            'duration_ms' => $report->durationMs(),
            'skipped' => $report->skipped(),
            'counts' => $report->counts(),
            'findings' => array_map(static fn (Finding $f): array => $f->toArray(), $report->findings()),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
