<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Validation rules permitting SVG uploads (`mimes:...,svg` / `image/svg+xml`) allow stored XSS when served inline from the same origin. */
final class SvgUploadAllowed extends BaseFileCheck
{
    private const PATTERN = '/(?:mimes:|mimetypes:|extensions:)[^;\'"\]]*\bsvg\b|mimetypes\s*(?:\(|=>)[^;\n]*image\/svg\+xml|File::types\s*\([^)]*[\'"]svg[\'"]/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (stripos($context->files->text($file), 'svg') === false) {
            return [];
        }
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match(self::PATTERN, $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Upload validation explicitly permits SVG files: SVG documents can embed executable <script> and event handlers (stored XSS if served inline on your origin).',
                    'Restrict uploads to raster formats (png, jpg, webp, avif), or sanitize uploaded SVGs strictly and serve them from a sandboxed domain with Content-Disposition: attachment.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
