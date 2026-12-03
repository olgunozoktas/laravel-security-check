<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Cache::remember()/rememberForever()/flexible() using a static key while computing user-specific auth() data serves one user's data to all users. */
final class UnscopedCacheKey extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if ((! str_contains($raw, 'remember') && ! str_contains($raw, 'flexible')) || (! str_contains($raw, 'Cache::') && ! str_contains($raw, 'cache()'))) {
            return [];
        }
        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            // Static string literal cache key (no variable interpolation and no `.` concatenation before the comma).
            // Also Cache::flexible() and a chosen store or tag set: Cache::store('redis')->remember(), Cache::tags([...])->remember().
            if (preg_match('/(?:Cache::|cache\(\)->)(?:(?:store|tags)\s*\([^)]*\)\s*->\s*)?(?:remember(?:Forever)?|flexible)\s*\(\s*(?:\'[^\']+\'|"[^"$]+")\s*,/', $line) !== 1) {
                continue;
            }
            $body = implode("\n", array_slice($lines, $i, 18));
            if (preg_match('/\b(?:auth\s*\(\s*\)->(?:id|user)\s*\(|Auth::(?:id|user)\s*\()|\$request->user\s*\(/', $body) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'Cache::remember() uses a static global key while reading auth()/user data inside the callback: every user receives the first user\'s cached data.',
                    'Include the user or tenant ID in the cache key (for example "dashboard:".auth()->id()).',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
