<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Formatters;

use Olgun\SecurityCheck\Report;

/**
 * Strategy interface for rendering a security report (`text`, `json`, `sarif`, `github`).
 */
interface ReportFormatter
{
    public function format(Report $report): string;
}
