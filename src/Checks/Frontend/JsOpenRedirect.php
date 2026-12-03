<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Client-side open redirects and javascript: navigation driven directly from URL query/hash/referrer parameters. */
final class JsOpenRedirect extends FrontendCheck implements FileCheck
{
    private const TAINT = '(?:URLSearchParams|searchParams\.get|location\.search|location\.hash|document\.referrer|window\.name)';

    private const NAV_SINK = '/(?:(?:window\.)?location(?:\.href)?\s*=\s*|(?:window\.)?location\.(?:assign|replace)\s*\(|window\.open\s*\()[^\n;]*'.self::TAINT.'/';

    public function files(Context $context): array
    {
        return [...$context->frontendFiles(), ...$context->bladeFiles()];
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
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, 'location') && ! str_contains($rawText, 'window.open')) {
            return [];
        }
        $raw = $context->files->lines($file);
        $out = [];

        if (str_ends_with($file, '.blade.php')) {
            foreach ($this->bladeScripts($context, $file) as [$script, $offset]) {
                foreach (explode("\n", $script) as $i => $line) {
                    if (preg_match(self::NAV_SINK, $line) === 1) {
                        $ln = $offset + $i + 1;
                        $out[] = $this->finding(Severity::Medium, 'Browser navigation target comes directly from URL/referrer input: attackers can trigger phishing redirects or javascript: execution.', 'Parse with new URL(target, window.location.origin) and verify url.origin === window.location.origin and protocol is http:/https:.', $file, $ln, $raw[$ln - 1] ?? $line);
                    }
                }
            }

            return $out;
        }

        foreach ($context->files->jsLines($file) as $i => $line) {
            if (preg_match(self::NAV_SINK, $line) === 1) {
                $out[] = $this->finding(Severity::Medium, 'Browser navigation target comes directly from URL/referrer input: attackers can trigger phishing redirects or javascript: execution.', 'Parse with new URL(target, window.location.origin) and verify url.origin === window.location.origin and protocol is http:/https:.', $file, $i + 1, $raw[$i] ?? $line);
            }
        }

        return $out;
    }
}
