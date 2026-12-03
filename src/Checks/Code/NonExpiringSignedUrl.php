<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Permanent URL::signedRoute() for auth, reset, invite, impersonate, download or billing links never expires if leaked. */
final class NonExpiringSignedUrl extends BaseFileCheck
{
    private const SENSITIVE_ROUTE = '/URL::signedRoute\s*\(\s*[\'"]([^\'"]*(?:login|auth|magic|verify|reset|password|invite|impersonat|download|export|billing|invoice|checkout|token|confirm)[^\'"]*)[\'"]/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), 'signedRoute')) {
            return [];
        }
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match(self::SENSITIVE_ROUTE, $line, $m) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    "URL::signedRoute('{$m[1]}') generates a permanent signed URL that never expires if forwarded or logged.",
                    'Use URL::temporarySignedRoute(\''.$m[1].'\', now()->addMinutes(30), [...]) with a short expiration window.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
