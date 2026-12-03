<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use InvalidArgumentException;
use Olgun\SecurityCheck\Formatters\GithubActionsFormatter;
use Olgun\SecurityCheck\Formatters\JsonFormatter;
use Olgun\SecurityCheck\Formatters\ReportFormatter;
use Olgun\SecurityCheck\Formatters\SarifFormatter;
use Olgun\SecurityCheck\Formatters\TextFormatter;

/**
 * The security check result. Uses Strategy formatters (`text`, `json`, `sarif`, `github`) so new output formats do not
 * bloat the report value object.
 */
final class Report
{
    public const FORMATS = ['text', 'json', 'sarif', 'github'];

    /**
     * @param  list<Finding>  $findings
     * @param  list<string>  $skipped
     */
    public function __construct(
        private readonly array $findings,
        private readonly array $skipped,
        private readonly int $checks,
        private readonly int $files,
        private readonly int $large = 0,
        private readonly int $suppressed = 0,
        private readonly int $durationMs = 0,
        private readonly int $baselined = 0,
        private readonly int $staleBaseline = 0,
    ) {}

    /** @return list<Finding> */
    public function findings(): array
    {
        return $this->findings;
    }

    /** @return list<string> */
    public function skipped(): array
    {
        return $this->skipped;
    }

    public function checksCount(): int
    {
        return $this->checks;
    }

    public function filesRead(): int
    {
        return $this->files;
    }

    public function largeFilesSkipped(): int
    {
        return $this->large;
    }

    public function suppressed(): int
    {
        return $this->suppressed;
    }

    public function durationMs(): int
    {
        return $this->durationMs;
    }

    public function baselined(): int
    {
        return $this->baselined;
    }

    public function staleBaseline(): int
    {
        return $this->staleBaseline;
    }

    /** @return array<string, int> */
    public function counts(): array
    {
        $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($this->findings as $f) {
            $counts[$f->severity->value]++;
        }

        return $counts;
    }

    public function failsAt(Severity $floor): bool
    {
        foreach ($this->findings as $f) {
            if ($f->severity->rank() >= $floor->rank()) {
                return true;
            }
        }

        return false;
    }

    public function format(string $name): string
    {
        return self::formatter($name)->format($this);
    }

    public function json(): string
    {
        return (new JsonFormatter())->format($this);
    }

    public function sarif(): string
    {
        return (new SarifFormatter())->format($this);
    }

    public function github(): string
    {
        return (new GithubActionsFormatter())->format($this);
    }

    public function text(): string
    {
        return (new TextFormatter())->format($this);
    }

    public static function formatter(string $name): ReportFormatter
    {
        return match (strtolower($name)) {
            'text' => new TextFormatter(),
            'json' => new JsonFormatter(),
            'sarif' => new SarifFormatter(),
            'github' => new GithubActionsFormatter(),
            default => throw new InvalidArgumentException("Unsupported format: $name"),
        };
    }
}
