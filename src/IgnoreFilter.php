<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use Illuminate\Support\Str;

/**
 * Filters findings against configured `ignore_paths` and inline `security-check:ignore` /
 * `security-check:ignore-until(YYYY-MM-DD)` directives read strictly from real comments.
 *
 * Expired `ignore-until` directives stop suppressing findings and emit a warning; in `--strict` mode, an inline
 * suppression without a written reason also emits a hygiene finding.
 */
final class IgnoreFilter
{
    private const DIRECTIVE = '/security-check:ignore(?:-until\(\s*(\d{4}-\d{2}-\d{2})\s*\))?(?:\[\s*([a-z0-9_,\-\s]+?)\s*\])?([^\r\n*]*)/i';

    /**
     * @param  list<Finding>  $findings
     * @return array{0: list<Finding>, 1: int} [kept findings (plus any hygiene warnings), suppressed count]
     */
    public function filter(array $findings, Context $context): array
    {
        $ignorePaths = array_values(array_filter(array_map('strval', (array) $context->config('security-check.ignore_paths', []))));
        $kept = [];
        $suppressed = 0;
        $today = $context->today();
        $hygieneSeen = [];

        foreach ($findings as $finding) {
            if ($finding->file !== null && $ignorePaths !== [] && Str::is($ignorePaths, $finding->file)) {
                $suppressed++;

                continue;
            }
            $result = $this->evaluateInlineIgnore($finding, $context, $today);
            if ($result === 'suppressed') {
                $suppressed++;

                continue;
            }
            if ($result === 'suppressed_no_reason') {
                $suppressed++;
                if ($context->strict) {
                    $key = 'reason:'.$finding->file.':'.$finding->line.':'.$finding->check;
                    if (! isset($hygieneSeen[$key])) {
                        $hygieneSeen[$key] = true;
                        $kept[] = new Finding(
                            'inline-ignore-reason',
                            Severity::Medium,
                            "Inline security-check:ignore for [{$finding->check}] has no reason explaining why this line is safe.",
                            'Add a brief reason after the directive: // security-check:ignore['.$finding->check.'] validated above.',
                            $finding->file,
                            $finding->line,
                            $finding->code,
                        );
                    }
                }

                continue;
            }
            if (is_string($result) && str_starts_with($result, 'expired:')) {
                $until = substr($result, 8);
                $key = 'expired:'.$finding->file.':'.$finding->line.':'.$finding->check;
                if (! isset($hygieneSeen[$key])) {
                    $hygieneSeen[$key] = true;
                    $kept[] = new Finding(
                        'inline-ignore-expired',
                        Severity::Medium,
                        "Inline security-check:ignore-until({$until}) for [{$finding->check}] has expired and no longer suppresses this finding.",
                        'Fix the underlying security finding or review and extend the expiration date with justification.',
                        $finding->file,
                        $finding->line,
                        $finding->code,
                    );
                }
            }
            $kept[] = $finding;
        }

        return [$kept, $suppressed];
    }

    /** @return 'none'|'suppressed'|'suppressed_no_reason'|string ('expired:YYYY-MM-DD') */
    private function evaluateInlineIgnore(Finding $finding, Context $context, string $today): string
    {
        if ($finding->file === null || $finding->line === null || ! $context->files->exists($finding->file)) {
            return 'none';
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
                $until = $m[1] !== '' ? $m[1] : null;
                $scoped = isset($m[2]) && trim($m[2]) !== ''
                    ? array_map(static fn (string $s): string => strtolower(trim($s)), explode(',', $m[2]))
                    : [];
                if ($scoped !== [] && ! in_array(strtolower($finding->check), $scoped, true)) {
                    continue;
                }
                if ($until !== null && $until < $today) {
                    return 'expired:'.$until;
                }
                $reason = trim((string) preg_replace('/(?:-->|--\}\}|\*\/)\s*$/', '', $m[3] ?? ''));

                return $reason === '' ? 'suppressed_no_reason' : 'suppressed';
            }
        }

        return 'none';
    }
}
