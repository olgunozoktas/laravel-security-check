<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Laravel Octane reuses PHP workers across requests: static mutable user/request state or singletons capturing request/auth leak data across users. */
final class OctaneStateLeak extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function applies(Context $context): bool
    {
        return in_array('laravel/octane', $context->requiredPackages(), true)
            || $context->files->exists('config/octane.php')
            || $context->files->exists('vendor/laravel/octane');
    }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (! str_contains($raw, 'singleton') && ! str_contains($raw, 'static')) {
            return [];
        }
        $text = $context->files->phpText($file);
        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        // Singleton binding capturing current request or authenticated user (closure or arrow function).
        if (str_contains($text, 'singleton')
            && preg_match_all('/->singleton(?:If)?\s*\([^;]{0,120}(?:function\s*\([^)]*\)[^{]*\{[^}]{0,400}|fn\s*\([^)]*\)\s*=>[^;]{0,250})(?:\$app\s*\[\s*[\'"]request[\'"]\s*\]|\brequest\s*\(\s*\)|Auth::user\s*\(\s*\)|auth\s*\(\s*\)->user\s*\(\s*\))/s', $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches as $m) {
                $line = substr_count(substr($text, 0, (int) $m[0][1]), "\n") + 1;
                $out[] = $this->finding(
                    Severity::High,
                    'A container singleton captures the current request or Auth::user() under Laravel Octane: stale user/request state leaks into later requests on the same worker.',
                    'Use $this->app->scoped() or bind(), or pass a resolver closure fn () => $app[\'request\'] instead of injecting a request/user instance into a singleton.',
                    $file,
                    $line,
                    $rawLines[$line - 1] ?? '',
                );
            }
        }

        // Mutable static properties named for per-request/user/tenant state.
        foreach ($lines as $i => $line) {
            if (preg_match('/^\s*(?:public|protected|private)\s+static\s+(?!readonly\b)(?:[\w\\\\?|]+\s+)?\$(?:currentUser|user|authUser|tenant|currentTenant|workspace|request|session|token|actor|impersonator)\b/i', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'A mutable static property stores per-request or per-user state under Laravel Octane: values survive across requests in the same worker.',
                    'Store per-request state in Context, scoped container bindings, or request attributes instead of static properties.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
