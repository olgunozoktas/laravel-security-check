<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;

/** Template Method base for JavaScript, TypeScript, React, Vue, Svelte and Inertia frontend security checks. */
abstract class FrontendCheck extends BaseCheck
{
    public function group(): string { return 'frontend'; }

    public function applies(Context $context): bool
    {
        return $context->hasFrontend() || $context->bladeFiles() !== [];
    }

    /**
     * Extract inline `<script>` block contents from Blade views with 1-based starting line offsets.
     *
     * @return list<array{0: string, 1: int}> [comment-stripped script code, 0-based line offset]
     */
    protected function bladeScripts(Context $context, string $bladeFile): array
    {
        $text = $context->files->bladeText($bladeFile);
        if (! str_contains(strtolower($text), '<script')) {
            return [];
        }
        $blocks = [];
        if (preg_match_all('/<script\b(?![^>]*\btype\s*=\s*["\'](?:application\/(?:ld\+)?json|text\/template)["\'])[^>]*>(.*?)<\/script>/is', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches as $m) {
                $body = $m[1][0];
                if (trim($body) === '') {
                    continue;
                }
                $offset = substr_count($text, "\n", 0, (int) $m[1][1]);
                $blocks[] = [\Olgun\SecurityCheck\SourceMasker::stripJsComments($body), $offset];
            }
        }

        return $blocks;
    }

    /** True when an expression is wrapped in a known HTML sanitizer or escaper call. */
    protected function isSanitized(string $expr): bool
    {
        return preg_match('/\b(?:DOMPurify\.sanitize|sanitize\w*|purify\w*|escape\w*|esc\w*|encode\w*)\s*\(/i', $expr) === 1;
    }
}
