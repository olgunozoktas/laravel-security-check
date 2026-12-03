<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Vue v-html, Svelte {@html}, Vue runtime compile() and javascript: / $route.query URL bindings. */
final class VueDangerousHtml extends FrontendCheck
{
    public function applies(Context $context): bool
    {
        return $context->vueSvelteFiles() !== [] || $context->files->grepBlade($context->bladeFiles(), '/\bv-html\s*=/') !== [];
    }

    public function run(Context $context): array
    {
        $out = [];
        $files = [...$context->vueSvelteFiles(), ...$context->bladeFiles()];

        foreach ($files as $file) {
            $isBlade = str_ends_with($file, '.blade.php');
            $masked = $isBlade ? $context->files->bladeLines($file) : $context->files->jsLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match('/\bv-html\s*=\s*["\']([^"\']+)["\']/', $line, $m) === 1 && ! $this->isSanitized($m[1])) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Vue v-html renders raw innerHTML without sanitization: any user-controlled value becomes XSS.',
                        'Use mustache interpolation ({{ value }}) or sanitize first with DOMPurify.sanitize().',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (str_ends_with($file, '.svelte') && preg_match('/\{@html\s+([^}]+)\}/', $line, $m) === 1 && ! $this->isSanitized($m[1])) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Svelte {@html ...} injects raw HTML without sanitization: any user-controlled value becomes XSS.',
                        'Render plain text with {value} or sanitize HTML first with DOMPurify.sanitize().',
                        $file,
                        $ln,
                        $code,
                    );
                }

                if (! $isBlade && preg_match('/(?:v-bind:|:)(?:href|src|action)\s*=\s*["\'][^"\']*(?:javascript:|\$route\.query)/i', $line, $m) === 1) {
                    $jsProto = stripos($m[0], 'javascript:') !== false;
                    $out[] = $this->finding(
                        $jsProto ? Severity::High : Severity::Medium,
                        $jsProto ? 'A Vue/Svelte URL binding uses a javascript: URI.'
                            : 'A Vue URL binding takes its value directly from $route.query without scheme validation.',
                        'Validate that bound URLs use http:, https:, or a relative path starting with "/".',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        return $out;
    }
}
