<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Environment checks (`!== 'production'` or `isLocal()`) bypassing auth, gates, or webhook signature checks fail open on staging or misnamed environments. */
final class EnvAuthBypass extends BaseFileCheck
{
    private const SECURITY_CONTEXT = '/(?:Auth|Middleware|Policies|Policy|Gate|Webhook|Signature|Permission|Admin)/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (! str_contains($raw, 'isLocal') && ! str_contains($raw, 'environment') && ! str_contains($raw, 'app.env') && ! str_contains($raw, 'APP_ENV')) {
            return [];
        }
        if (preg_match(self::SECURITY_CONTEXT, $file) !== 1 && preg_match('/Gate::(?:before|define)|verifySignature|hash_equals|constructEvent|canAccess/', $raw) !== 1) {
            return [];
        }

        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            // Only flag `if (...)` branches that return early/bypass — never `abort_unless(app()->isLocal(), 404)` guards!
            if (preg_match('/\bif\s*\(/', $line) !== 1 || preg_match('/\babort_(?:if|unless)\s*\(/', $line) === 1) {
                continue;
            }
            $window = implode("\n", array_slice($lines, $i, 4));
            $bypasses = preg_match('/return\s+(?:true|\$next\s*\(\s*\$request\s*\))\s*;/', $window) === 1;
            if (! $bypasses) {
                continue;
            }

            if (preg_match('/(?:config\s*\(\s*[\'"]app\.env[\'"]\s*\)|app\s*\(\s*\)->environment\s*\(\s*\)|env\s*\(\s*[\'"]APP_ENV[\'"]\s*\))\s*!==?\s*[\'"]production[\'"]|!\s*app\s*\(\s*\)->(?:isProduction|environment\s*\(\s*[\'"]production[\'"]\s*\))/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'Auth, gate, or webhook verification is bypassed whenever APP_ENV !== \'production\': staging, preview, or misnamed production environments fail open.',
                    'Enforce authorization and signature verification in every environment, or gate test bypasses behind an explicit opt-in testing flag.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            } elseif (preg_match('/app\s*\(\s*\)->(?:isLocal\s*\(\s*\)|environment\s*\(\s*[\'"]local[\'"]\s*\))/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Auth, gate, or webhook verification is bypassed when app()->isLocal(): a misconfigured APP_ENV=local silently disables security enforcement.',
                    'Avoid environment-based auth bypasses in production code; test with real signed payloads or test fakes instead.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
