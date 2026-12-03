<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;

/** Human-readable terminal report (`file:line` first so terminals make it clickable). */
final class TextFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        $out = [];
        foreach ($report->findings() as $f) {
            $where = $f->file !== null ? $f->file.($f->line !== null ? ':'.$f->line : '').'  ' : '';
            $out[] = sprintf('%-6s %s[%s] %s', strtoupper($f->severity->value), $where, $f->check, $f->message);
            if ($f->code !== null && $f->code !== '') {
                $out[] = '       '.$f->code;
            }
            $out[] = '       Fix: '.$f->remedy;
            $out[] = '';
        }
        $c = $report->counts();
        $skipped = $report->skipped();
        $extra = [];
        if ($report->suppressed() > 0) {
            $extra[] = sprintf('%d ignored', $report->suppressed());
        }
        if ($report->baselined() > 0) {
            $extra[] = sprintf('%d baselined', $report->baselined());
        }
        if ($report->staleBaseline() > 0) {
            $extra[] = sprintf('%d stale baseline', $report->staleBaseline());
        }
        if ($report->durationMs() > 0) {
            $extra[] = sprintf('%d ms', $report->durationMs());
        }
        $suffix = $extra === [] ? '' : ' ('.implode(', ', $extra).')';

        $out[] = sprintf(
            '%d checks, %d files read (%d over 1 MB skipped as data), %d checks skipped (%s). Findings: %d high, %d medium, %d low, %d info%s.',
            $report->checksCount(),
            $report->filesRead(),
            $report->largeFilesSkipped(),
            count($skipped),
            $skipped === [] ? 'none' : implode(', ', $skipped),
            $c['high'],
            $c['medium'],
            $c['low'],
            $c['info'],
            $suffix,
        );

        return implode("\n", $out);
    }
}
