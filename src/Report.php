<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use InvalidArgumentException;
use Olgun\SecurityCheck\Formatters\GithubActionsFormatter;
use Olgun\SecurityCheck\Formatters\JsonFormatter;
use Olgun\SecurityCheck\Formatters\JunitFormatter;
use Olgun\SecurityCheck\Formatters\MarkdownFormatter;
use Olgun\SecurityCheck\Formatters\ReportFormatter;
use Olgun\SecurityCheck\Formatters\SarifFormatter;
use Olgun\SecurityCheck\Formatters\TextFormatter;

/**
 * The security check result. Uses Strategy formatters (`text`, `json`, `sarif`, `github`, `markdown`, `junit`) so new
 * output formats do not bloat the report value object.
 */
final class Report
{
    public const FORMATS = ['text', 'json', 'sarif', 'github', 'markdown', 'junit'];

    /**
     * @param  list<Finding>  $findings
     * @param  list<string>  $skipped
     * @param  array<string, float>  $timings  check name => its own cumulative ms (no shared reads or views)
     * @param  array{lists?: float, reads?: float, tokenizer?: float}  $shared  ms of the shared file lists, reads and views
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
        private readonly array $timings = [],
        private readonly int $cacheHits = 0,
        private readonly int $cacheMisses = 0,
        private readonly array $shared = [],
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

    /** @return array<string, float> check name => cumulative elapsed ms (descending) */
    public function timings(): array
    {
        return $this->timings;
    }

    /**
     * The ms of the shared work that no check line holds: the file lists (and `applies()`), the file reads, and the
     * parsed views (the PHP tokenizer pass, the Blade and JS comment masks, the taint map).
     *
     * @return array{lists: float, reads: float, tokenizer: float}
     */
    public function sharedMs(): array
    {
        return [
            'lists' => (float) ($this->shared['lists'] ?? 0.0),
            'reads' => (float) ($this->shared['reads'] ?? 0.0),
            'tokenizer' => (float) ($this->shared['tokenizer'] ?? 0.0),
        ];
    }

    public function cacheHits(): int
    {
        return $this->cacheHits;
    }

    public function cacheMisses(): int
    {
        return $this->cacheMisses;
    }

    public function profileText(int $limit = 15): string
    {
        $lines = [
            '',
            sprintf(
                'Profile: %d ms total · %d checks · %d files · cache %d hits / %d misses',
                $this->durationMs,
                $this->checks,
                $this->files,
                $this->cacheHits,
                $this->cacheMisses,
            ),
        ];
        if ($this->shared !== []) {
            $shared = $this->sharedMs();
            $lines[] = sprintf('  %-34s %7.2f ms', '(file lists)', $shared['lists']);
            $lines[] = sprintf('  %-34s %7.2f ms', '(file reads)', $shared['reads']);
            $lines[] = sprintf('  %-34s %7.2f ms', '(tokenizer)', $shared['tokenizer']);
        }
        $top = array_slice($this->timings, 0, $limit, true);
        foreach ($top as $name => $ms) {
            $lines[] = sprintf('  %-34s %7.2f ms', $name, $ms);
        }

        return implode("\n", $lines);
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

    public function markdown(): string
    {
        return (new MarkdownFormatter())->format($this);
    }

    public function junit(): string
    {
        return (new JunitFormatter())->format($this);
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
            'markdown' => new MarkdownFormatter(),
            'junit' => new JunitFormatter(),
            default => throw new InvalidArgumentException("Unsupported format: $name"),
        };
    }
}
