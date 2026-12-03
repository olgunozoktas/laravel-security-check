<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Vite build sourcemap: true or 'inline' publishes full unminified TypeScript/React/Vue source maps to production browsers. */
final class ViteSourceMaps extends FrontendCheck implements FileCheck
{
    private const CONFIGS = ['vite.config.js', 'vite.config.ts', 'vite.config.mjs', 'vite.config.cjs'];

    public function applies(Context $context): bool
    {
        return $this->files($context) !== [];
    }

    public function files(Context $context): array
    {
        return array_values(array_filter(self::CONFIGS, static fn (string $f): bool => $context->files->exists($f)));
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
        if (! str_contains($context->files->text($file), 'sourcemap')) {
            return [];
        }
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($context->files->jsLines($file) as $i => $line) {
            if (preg_match('/\bsourcemap\s*:\s*(?:true|[\'"]inline[\'"])\b/i', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Vite config enables public production source maps (sourcemap: true / \'inline\'), exposing full unminified frontend source code.',
                    'Set build.sourcemap to false (or \'hidden\' to upload maps privately to an error tracker without linking them in public bundles).',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
