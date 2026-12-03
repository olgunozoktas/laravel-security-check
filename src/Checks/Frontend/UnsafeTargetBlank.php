<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** External or dynamic `<a target="_blank">` links with explicit `rel="opener"` or missing `noopener`/`noreferrer`. */
final class UnsafeTargetBlank extends FrontendCheck
{
    public function run(Context $context): array
    {
        $out = [];
        $files = [...$context->bladeFiles(), ...$context->frontendFiles()];

        foreach ($files as $file) {
            $text = str_ends_with($file, '.blade.php') ? $context->files->bladeText($file) : $context->files->jsText($file);
            if (stripos($text, '_blank') === false) {
                continue;
            }
            if (preg_match_all('/<a\b(?P<attrs>(?:[^>"\']|"[^"]*"|\'[^\']*\'|\{[^}]*\})*?)>/is', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
                continue;
            }
            foreach ($matches as $m) {
                $attrs = $m['attrs'][0];
                if (preg_match('/\btarget\s*=\s*["\']_blank["\']/i', $attrs) !== 1) {
                    continue;
                }
                $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
                $raw = $context->files->line($file, $line);

                if (preg_match('/\brel\s*=\s*["\'][^"\']*\bopener\b[^"\']*["\']/i', $attrs) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        '<a target="_blank" rel="opener"> explicitly grants the opened page access to window.opener (reverse tabnabbing).',
                        'Replace rel="opener" with rel="noopener noreferrer".',
                        $file,
                        $line,
                        $raw,
                    );

                    continue;
                }

                // Check only external (http/https) or dynamic hrefs missing noopener/noreferrer.
                $isExternalOrDynamic = preg_match('/(?::href|v-bind:href|x-bind:href)\s*=|\bhref\s*=\s*(?:\{|["\'](?:https?:\/\/|\{\{))/i', $attrs) === 1;
                if ($isExternalOrDynamic && preg_match('/\brel\s*=\s*["\'][^"\']*\b(?:noopener|noreferrer)\b/i', $attrs) !== 1) {
                    $out[] = $this->finding(
                        Severity::Low,
                        'External or dynamic <a target="_blank"> lacks rel="noopener noreferrer" (defense in depth for older browsers and WebViews).',
                        'Add rel="noopener noreferrer" alongside target="_blank".',
                        $file,
                        $line,
                        $raw,
                    );
                }
            }
        }

        return $out;
    }
}
