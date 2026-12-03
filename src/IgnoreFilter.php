<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use Illuminate\Support\Str;

/**
 * Filters findings against configured `ignore_paths` and inline `security-check:ignore` comments.
 * Inline directives are read strictly from real comments extracted by SourceMasker, never from strings.
 */
final class IgnoreFilter
{
    private const DIRECTIVE = '/security-check:ignore(?:\[\s*([a-z0-9_,\-\s]+?)\s*\])?/i';

    /**
     * @param  list<Finding>  $findings
     * @return array{0: list<Finding>, 1: int} [kept findings, suppressed count]
     */
    public function filter(array $findings, Context $context): array
    {
        $ignorePaths = array_values(array_filter(array_map('strval', (array) $context->config('security-check.ignore_paths', []))));
        $kept = [];
        $suppressed = 0;

        foreach ($findings as $finding) {
            if ($finding->file !== null && $ignorePaths !== [] && Str::is($ignorePaths, $finding->file)) {
                $suppressed++;

                continue;
            }
            if ($this->hasInlineIgnore($finding, $context)) {
                $suppressed++;

                continue;
            }
            $kept[] = $finding;
        }

        return [$kept, $suppressed];
    }

    private function hasInlineIgnore(Finding $finding, Context $context): bool
    {
        if ($finding->file === null || $finding->line === null || ! $context->files->exists($finding->file)) {
            return false;
        }
        $comments = $context->files->commentsByLine($finding->file);
        foreach ([$finding->line, $finding->line - 1] as $ln) {
            $comment = $comments[$ln] ?? null;
            if ($comment === null) {
                continue;
            }
            if (preg_match_all(self::DIRECTIVE, $comment, $matches, PREG_SET_ORDER) === 0) {
                continue;
            }
            foreach ($matches as $m) {
                $scoped = isset($m[1]) && trim($m[1]) !== ''
                    ? array_map(static fn (string $s): string => strtolower(trim($s)), explode(',', $m[1]))
                    : [];
                if ($scoped === [] || in_array(strtolower($finding->check), $scoped, true)) {
                    return true;
                }
            }
        }

        return false;
    }
}
