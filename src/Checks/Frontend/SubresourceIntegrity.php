<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** External CDN `<script>` and `<link rel="stylesheet">` tags without Subresource Integrity (`integrity="sha..."`) risk supply-chain tampering. */
final class SubresourceIntegrity extends FrontendCheck implements FileCheck
{
    // Dynamic loaders whose response varies by UA/config and cannot use static SRI hashes.
    private const DYNAMIC_HOSTS = '/https?:\/\/(?:fonts\.googleapis\.com|www\.googletagmanager\.com|www\.google-analytics\.com|js\.stripe\.com|challenges\.cloudflare\.com|static\.cloudflareinsights\.com|cdn\.paddle\.com|www\.paypal\.com|www\.google\.com\/recaptcha|plausible\.io)\b/i';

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
        $rawText = $context->files->text($file);
        if (stripos($rawText, 'http://') === false && stripos($rawText, 'https://') === false) {
            return [];
        }
        $text = str_ends_with($file, '.blade.php') ? $context->files->bladeText($file) : $context->files->jsText($file);
        $out = [];

        $rx = '/<(?:script\b(?P<sattrs>(?:[^>"\']|"[^"]*"|\'[^\']*\')*?)|link\b(?P<lattrs>(?:[^>"\']|"[^"]*"|\'[^\']*\')*?))>/is';
        if (preg_match_all($rx, $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }

        foreach ($matches as $m) {
            $isScript = ($m['sattrs'][0] ?? '') !== '';
            $attrs = $isScript ? $m['sattrs'][0] : ($m['lattrs'][0] ?? '');
            if (! $isScript && preg_match('/\brel\s*=\s*["\']stylesheet["\']/i', $attrs) !== 1) {
                continue;
            }
            $urlAttr = $isScript ? 'src' : 'href';
            if (preg_match('/\b'.$urlAttr.'\s*=\s*["\'](https?:\/\/[^"\']+)["\']/i', $attrs, $um) !== 1) {
                continue;
            }
            $url = $um[1];
            if (preg_match('/^https?:\/\/(?:localhost|127\.0\.0\.1)\b/i', $url) === 1 || preg_match(self::DYNAMIC_HOSTS, $url) === 1) {
                continue;
            }
            if (preg_match('/\bintegrity\s*=\s*["\']sha(?:256|384|512)-/i', $attrs) === 1) {
                continue;
            }

            $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
            $out[] = $this->finding(
                Severity::Low,
                "External CDN resource ({$url}) is loaded without Subresource Integrity (integrity=\"sha384-...\").",
                'Self-host the asset through Vite, or add integrity="sha384-..." and crossorigin="anonymous" to the tag.',
                $file,
                $line,
                $context->files->line($file, $line),
            );
        }

        return $out;
    }
}
