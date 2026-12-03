<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** An Alpine-bound href, src or action: a "javascript:" URL in the value runs code on a click (the reviewer's `bind-url-no-scheme-check`). */
final class UrlBinding extends AlpineCheck
{
    public function run(Context $context): array
    {
        $safeFunctions = array_values(array_filter(array_map('strval', (array) $context->config('security-check.safe_url_functions', []))));
        $rx = '/(?P<prefix>x-bind:|(?<![\w-]):)(?:href|src|action|formaction)\s*=\s*(?P<q>["\'])(?P<val>(?:(?!(?P=q)).)+)(?P=q)/';
        $out = [];

        foreach ($context->bladeFiles() as $file) {
            $text = $context->files->bladeText($file);
            if (preg_match_all($rx, $text, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
                continue;
            }
            foreach ($all as $m) {
                [$whole, $at] = $m[0];
                $prefix = $m['prefix'][0];
                $val = trim($m['val'][0]);

                if ($prefix === ':' && AlpineSource::isComponentTag($text, $at)) {
                    continue; // Blade component PHP prop (<x-form :action="[...]">)
                }
                if (AlpineSource::looksLikePhp($whole) || preg_match('/^[\'`]/', $val) === 1) {
                    continue; // a Blade binding, or a literal string
                }
                if (AlpineSource::wrappedInSafeFunction($val, $safeFunctions)) {
                    continue; // explicitly sanitized through a configured URL helper
                }
                $line = substr_count($text, "\n", 0, $at) + 1;
                $out[] = $this->finding(
                    Severity::Low,
                    'An Alpine-bound URL: a "javascript:" value in it runs code when it is clicked.',
                    'Allow only http(s) (and relative) URLs on the server, or wrap it in a sanitizer listed in security-check.safe_url_functions.',
                    $file,
                    $line,
                    $whole,
                );
            }
        }

        return $out;
    }
}
