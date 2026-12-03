<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\SecurityStandards;

/** JUnit XML formatter (`--format=junit`) for GitLab CI, Jenkins, CircleCI, and Azure DevOps test panels. */
final class JunitFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        $findings = $report->findings();
        $failures = count($findings);
        $tests = max($report->checksCount(), $failures);
        $time = sprintf('%.3f', $report->durationMs() / 1000);

        $lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<testsuites>',
            sprintf(
                '  <testsuite name="laravel-security-check" tests="%d" failures="%d" errors="0" time="%s">',
                $tests,
                $failures,
                $time,
            ),
        ];

        if ($findings === []) {
            $lines[] = '    <testcase classname="laravel-security-check" name="all-checks"/>';
        } else {
            foreach ($findings as $f) {
                $where = ($f->file ?? 'app').($f->line !== null ? ':'.$f->line : '');
                $cwe = SecurityStandards::cwe($f->check);
                $type = strtoupper($f->severity->value).($cwe !== null ? " ({$cwe})" : '');
                $body = $f->message."\nFix: ".$f->remedy.($f->code !== null ? "\nCode: ".$f->code : '');

                $lines[] = sprintf(
                    '    <testcase classname="%s" name="%s">',
                    $this->xml($f->check),
                    $this->xml($where),
                );
                $lines[] = sprintf(
                    '      <failure type="%s" message="%s">%s</failure>',
                    $this->xml($type),
                    $this->xml($f->message),
                    $this->xml($body),
                );
                $lines[] = '    </testcase>';
            }
        }

        $lines[] = '  </testsuite>';
        $lines[] = '</testsuites>';

        return implode("\n", $lines);
    }

    private function xml(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }
}
