<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\SecurityStandards;
use Olgun\SecurityCheck\Severity;

/** Pull-request-ready Markdown table formatter (`--format=markdown`) for GitHub/GitLab CI comments. */
final class MarkdownFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        $c = $report->counts();
        $lines = [
            '## Laravel Security Check',
            '',
            sprintf(
                '| High | Medium | Low | Info | Checks | Files | Duration |',
            ),
            '|---:|---:|---:|---:|---:|---:|---:|',
            sprintf(
                '| %d | %d | %d | %d | %d | %d | %d ms |',
                $c['high'],
                $c['medium'],
                $c['low'],
                $c['info'],
                $report->checksCount(),
                $report->filesRead(),
                $report->durationMs(),
            ),
            '',
        ];

        $meta = [];
        if ($report->suppressed() > 0) {
            $meta[] = "Suppressed: {$report->suppressed()}";
        }
        if ($report->baselined() > 0) {
            $meta[] = "Baselined: {$report->baselined()}";
        }
        if ($report->staleBaseline() > 0) {
            $meta[] = "Stale baseline entries: {$report->staleBaseline()}";
        }
        if ($meta !== []) {
            $lines[] = '> '.implode(' · ', $meta);
            $lines[] = '';
        }

        if ($report->findings() === []) {
            $lines[] = 'No security findings reported.';

            return implode("\n", $lines);
        }

        $lines[] = '| Severity | Check | CWE | Location | Details |';
        $lines[] = '|---|---|---|---|---|';

        foreach ($report->findings() as $f) {
            $badge = match ($f->severity) {
                Severity::High => '**HIGH**',
                Severity::Medium => 'MEDIUM',
                Severity::Low => 'LOW',
                Severity::Info => 'INFO',
            };
            $cwe = SecurityStandards::cwe($f->check);
            $cweCell = $cwe !== null ? "[{$cwe}](".SecurityStandards::cweUrl($cwe).')' : '-';
            $where = $f->file !== null ? '`'.$f->file.($f->line !== null ? ':'.$f->line : '').'`' : '-';
            $details = $this->escapeCell($f->message).' **Fix:** '.$this->escapeCell($f->remedy);

            $lines[] = "| {$badge} | `{$f->check}` | {$cweCell} | {$where} | {$details} |";
        }

        return implode("\n", $lines);
    }

    private function escapeCell(string $text): string
    {
        return str_replace(['|', "\r", "\n"], ['\\|', '', ' '], $text);
    }
}
