<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\Severity;

/** GitHub Actions workflow annotation formatter (`::error`, `::warning`, `::notice`). */
final class GithubActionsFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        $lines = [];
        foreach ($report->findings() as $f) {
            $cmd = match ($f->severity) {
                Severity::High => 'error',
                Severity::Medium => 'warning',
                Severity::Low, Severity::Info => 'notice',
            };
            $meta = ['title='.self::escapeProp($f->check)];
            if ($f->file !== null) {
                $meta[] = 'file='.self::escapeProp($f->file);
            }
            if ($f->line !== null && $f->line > 0) {
                $meta[] = 'line='.$f->line;
            }
            $msg = self::escapeData($f->message.' Fix: '.$f->remedy);
            $lines[] = sprintf('::%s %s::%s', $cmd, implode(',', $meta), $msg);
        }

        return implode("\n", $lines);
    }

    private static function escapeProp(string $value): string
    {
        return str_replace(['%', "\r", "\n", ':', ','], ['%25', '%0D', '%0A', '%3A', '%2C'], $value);
    }

    private static function escapeData(string $value): string
    {
        return str_replace(['%', "\r", "\n"], ['%25', '%0D', '%0A'], $value);
    }
}
