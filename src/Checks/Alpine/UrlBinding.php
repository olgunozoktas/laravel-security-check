<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** An Alpine-bound href, src or action: a "javascript:" URL in the value runs code on a click (the reviewer's `bind-url-no-scheme-check`). */
final class UrlBinding extends AlpineCheck implements FileCheck
{
    public function files(Context $context): array
    {
        return $context->bladeFiles();
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (! str_contains($raw, ':href') && ! str_contains($raw, ':src') && ! str_contains($raw, ':action') && ! str_contains($raw, ':formaction')) {
            return [];
        }
        $safeFunctions = array_values(array_filter(array_map('strval', (array) $context->config('security-check.safe_url_functions', []))));
        $rx = '/(?P<prefix>x-bind:|(?<![\w-]):)(?:href|src|action|formaction)\s*=\s*(?P<q>["\'])(?P<val>(?:(?!(?P=q)).)+)(?P=q)/';
        $text = $context->files->bladeText($file);
        if (preg_match_all($rx, $text, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }
        $out = [];
        foreach ($all as $m) {
            [$whole, $at] = $m[0];
            $prefix = $m['prefix'][0];
            $val = trim($m['val'][0]);

            if ($prefix === ':' && AlpineSource::isComponentTag($text, $at)) {
                continue;
            }
            if (AlpineSource::looksLikePhp($whole) || preg_match('/^[\'`]/', $val) === 1) {
                continue;
            }
            if (AlpineSource::wrappedInSafeFunction($val, $safeFunctions)) {
                continue;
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

        return $out;
    }
}
