<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Alpine;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** x-html puts its value into innerHTML: an XSS when the value holds anything a user wrote (alpinejs-security, seam A). */
final class XHtml extends AlpineCheck
{
    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->bladeFiles() as $file) {
            $maskedLines = $context->files->bladeLines($file);
            $rawLines = $context->files->lines($file);
            foreach ($maskedLines as $i => $masked) {
                if (preg_match_all('/\bx-html\s*=\s*(?P<q>["\'])(?P<val>.*?)(?P=q)/', $masked, $all, PREG_SET_ORDER) === 0) {
                    continue;
                }
                foreach ($all as $m) {
                    if (preg_match('/^\s*DOMPurify\.sanitize\s*\(/', $m['val']) === 1) {
                        continue; // DOMPurify's default allow-list strips scripts and x-* directives
                    }
                    $out[] = $this->finding(
                        Severity::Medium,
                        'x-html writes its value into innerHTML: if any part comes from a user, a script runs, and Alpine also compiles any x-* attribute in it.',
                        'Use x-text. If HTML is wanted, sanitize it with DOMPurify.sanitize() or a server-side allow-list sanitiser (a deny-list keeps x-init and @click), or put x-ignore on the region.',
                        $file,
                        $i + 1,
                        $rawLines[$i] ?? $masked,
                    );
                }
            }
        }

        return $out;
    }
}
