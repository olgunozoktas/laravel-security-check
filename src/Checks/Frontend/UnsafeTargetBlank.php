<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** External or dynamic `<a target="_blank">` links with explicit `rel="opener"` or missing `noopener`/`noreferrer`. */
final class UnsafeTargetBlank extends FrontendCheck implements FileCheck
{
    public function files(Context $context): array
    {
        return [...$context->bladeFiles(), ...$context->frontendFiles()];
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
        if (stripos($context->files->text($file), '_blank') === false) {
            return [];
        }
        $text = str_ends_with($file, '.blade.php') ? $context->files->bladeText($file) : $context->files->jsText($file);
        if (preg_match_all('/<a\b(?P<attrs>(?:[^>"\']|"[^"]*"|\'[^\']*\'|\{[^}]*\})*?)>/is', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }
        $out = [];
        foreach ($matches as $m) {
            $attrs = $m['attrs'][0];
            if (preg_match('/\btarget\s*=\s*["\']_blank["\']/i', $attrs) !== 1) {
                continue;
            }
            $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
            $raw = $context->files->line($file, $line);

            $isSameOrigin = preg_match('/(?<![:\-])\bhref\s*=\s*["\'](?:\{\{\s*(?:route|action)\s*\(|\/(?![\/{]))/', $attrs) === 1;

            if (preg_match('/\brel\s*=\s*["\'][^"\']*\bopener\b[^"\']*["\']/i', $attrs) === 1) {
                if (! $isSameOrigin) {
                    $out[] = $this->finding(Severity::Medium, '<a target="_blank" rel="opener"> explicitly grants the opened page access to window.opener (reverse tabnabbing).', 'Replace rel="opener" with rel="noopener noreferrer".', $file, $line, $raw);
                }

                continue;
            }
            $isExternalOrDynamic = ! $isSameOrigin && preg_match('/(?::href|v-bind:href|x-bind:href)\s*=|\bhref\s*=\s*(?:\{|["\'](?:https?:\/\/|\{\{))/i', $attrs) === 1;
            if ($isExternalOrDynamic && preg_match('/\brel\s*=\s*["\'][^"\']*\b(?:noopener|noreferrer)\b/i', $attrs) !== 1) {
                $out[] = $this->finding(Severity::Low, 'External or dynamic <a target="_blank"> lacks rel="noopener noreferrer" (defense in depth for older browsers and WebViews).', 'Add rel="noopener noreferrer" alongside target="_blank".', $file, $line, $raw);
            }
        }

        return $out;
    }
}
