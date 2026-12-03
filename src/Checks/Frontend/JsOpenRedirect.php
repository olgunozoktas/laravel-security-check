<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Client-side open redirects and javascript: navigation driven directly from URL query/hash/referrer parameters. */
final class JsOpenRedirect extends FrontendCheck
{
    private const TAINT = '(?:URLSearchParams|searchParams\.get|location\.search|location\.hash|document\.referrer|window\.name)';

    private const NAV_SINK = '/(?:(?:window\.)?location(?:\.href)?\s*=\s*|(?:window\.)?location\.(?:assign|replace)\s*\(|window\.open\s*\()[^\n;]*'.self::TAINT.'/';

    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->frontendFiles() as $file) {
            $masked = $context->files->jsLines($file);
            $raw = $context->files->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match(self::NAV_SINK, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Browser navigation target comes directly from URL/referrer input: attackers can trigger phishing redirects or javascript: execution.',
                        'Parse with new URL(target, window.location.origin) and verify url.origin === window.location.origin and protocol is http:/https:.',
                        $file,
                        $i + 1,
                        $raw[$i] ?? $line,
                    );
                }
            }
        }
        foreach ($context->bladeFiles() as $file) {
            $raw = $context->files->lines($file);
            foreach ($this->bladeScripts($context, $file) as [$script, $offset]) {
                foreach (explode("\n", $script) as $i => $line) {
                    if (preg_match(self::NAV_SINK, $line) === 1) {
                        $ln = $offset + $i + 1;
                        $out[] = $this->finding(
                            Severity::Medium,
                            'Browser navigation target comes directly from URL/referrer input: attackers can trigger phishing redirects or javascript: execution.',
                            'Parse with new URL(target, window.location.origin) and verify url.origin === window.location.origin and protocol is http:/https:.',
                            $file,
                            $ln,
                            $raw[$ln - 1] ?? $line,
                        );
                    }
                }
            }
        }

        return $out;
    }
}
