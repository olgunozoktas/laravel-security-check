<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\Severity;

/** SARIF 2.1.0 formatter for GitHub Code Scanning and IDE security panels. */
final class SarifFormatter implements ReportFormatter
{
    public function format(Report $report): string
    {
        $rules = [];
        $results = [];

        foreach ($report->findings() as $f) {
            if (! isset($rules[$f->check])) {
                $rules[$f->check] = [
                    'id' => $f->check,
                    'shortDescription' => ['text' => $f->check],
                    'help' => ['text' => $f->remedy],
                    'defaultConfiguration' => ['level' => $this->level($f->severity)],
                ];
            }

            $result = [
                'ruleId' => $f->check,
                'level' => $this->level($f->severity),
                'message' => ['text' => $f->message.' Fix: '.$f->remedy],
            ];
            if ($f->file !== null) {
                $location = [
                    'physicalLocation' => [
                        'artifactLocation' => ['uri' => $f->file],
                    ],
                ];
                if ($f->line !== null && $f->line > 0) {
                    $location['physicalLocation']['region'] = ['startLine' => $f->line];
                }
                $result['locations'] = [$location];
            }
            $results[] = $result;
        }

        return (string) json_encode([
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => [
                    'driver' => [
                        'name' => 'laravel-security-check',
                        'informationUri' => 'https://github.com/olgunozoktas/laravel-security-check',
                        'rules' => array_values($rules),
                    ],
                ],
                'results' => $results,
            ]],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    private function level(Severity $severity): string
    {
        return match ($severity) {
            Severity::High => 'error',
            Severity::Medium => 'warning',
            Severity::Low, Severity::Info => 'note',
        };
    }
}
