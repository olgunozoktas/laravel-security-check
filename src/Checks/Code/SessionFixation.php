<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\PostFileCheck;
use Olgun\SecurityCheck\Severity;

/**
 * Auth::logout() without session invalidation (old session data and CSRF tokens stay valid). In --strict mode only,
 * also a hint for Auth::login()/attempt()/loginUsingId() without session()->regenerate(): Laravel's session guard
 * already regenerates the session at login (SessionGuard::updateSession()), so this is defense in depth for a custom
 * stateful guard, never a default finding.
 */
final class SessionFixation extends BaseFileCheck implements PostFileCheck
{
    private const LOGIN = '/(?:Auth::(?:guard\([^)]*\)\s*->\s*)?|auth\([^)]*\)\s*->\s*)(?:login|loginUsingId|attempt)\s*\(/';

    private const LOGIN_HINT = 'Authentication call without session()->regenerate(): Laravel\'s session guard regenerates the session at login, so this is a defense-in-depth hint for a custom stateful guard (--strict only).';

    private const REGENERATE = '/session\s*\(\s*\)->regenerate\s*\(|->session\s*\(\s*\)->regenerate\s*\(|Session::regenerate\s*\(/';

    public function group(): string { return 'code'; }

    /** A direct call (not through CheckRegistry) also runs the cross-file pass, as the registry does. */
    public function run(Context $context): array
    {
        return [...parent::run($context), ...$this->runGlobal($context)];
    }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (! str_contains($raw, 'login') && ! str_contains($raw, 'attempt') && ! str_contains($raw, 'logout')) {
            return [];
        }
        // Only inspect HTTP controllers, Livewire auth components, Fortify/Action auth handlers, and routes.
        if (! str_contains($file, 'Http/') && ! str_contains($file, 'Livewire/') && ! str_starts_with($file, 'routes/')) {
            return [];
        }
        $text = $context->files->phpText($file);
        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        $hasRegenerate = preg_match(self::REGENERATE, $text) === 1;
        $hasInvalidate = preg_match('/session\s*\(\s*\)->invalidate\s*\(|->session\s*\(\s*\)->invalidate\s*\(|Session::invalidate\s*\(/', $text) === 1
            || ($hasRegenerate && preg_match('/session\s*\(\s*\)->flush\s*\(|->session\s*\(\s*\)->flush\s*\(|Session::flush\s*\(/', $text) === 1);
        // A form request (the starter kits' LoginRequest) only checks the credentials: runGlobal() looks for the
        // regenerate() in the code that type-hints it, because that code is in other files.
        $formRequest = self::isFormRequest($file);

        foreach ($lines as $i => $line) {
            $ln = $i + 1;
            $code = $rawLines[$i] ?? $line;

            if ($context->strict && ! $hasRegenerate && ! $formRequest && preg_match(self::LOGIN, $line) === 1) {
                $out[] = $this->finding(
                    Severity::Low,
                    self::LOGIN_HINT,
                    'Call $request->session()->regenerate() right after authenticating the user, as the Laravel documentation shows.',
                    $file,
                    $ln,
                    $code,
                );
                $hasRegenerate = true; // Report once per file.
            } elseif (! $hasInvalidate && preg_match('/(?:Auth::(?:guard\([^)]*\)\s*->\s*)?|auth\([^)]*\)\s*->\s*)logout\s*\(\s*\)/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Auth::logout() without session()->invalidate() and regenerateToken(): old session data and CSRF tokens remain valid.',
                    'Call $request->session()->invalidate(); $request->session()->regenerateToken(); immediately after logging out.',
                    $file,
                    $ln,
                    $code,
                );
                $hasInvalidate = true;
            }
        }

        return $out;
    }

    /**
     * A form request that logs the user in is safe only when the code that type-hints it (a controller, a Fortify
     * action) regenerates the session. That code is in other files, so this runs after the per-file pass, uncached.
     * Like the login hint of checkFile(), it runs only in --strict mode.
     */
    public function runGlobal(Context $context): array
    {
        if (! $context->strict) {
            return [];
        }
        $requests = array_values(array_filter(
            $context->files->list(['app/Http/Requests'], ['.php']),
            static fn (string $f): bool => self::isFormRequest($f),
        ));
        if ($requests === []) {
            return [];
        }
        $users = null;
        $out = [];
        foreach ($requests as $file) {
            $lines = $context->files->phpLines($file);
            $loginLine = null;
            foreach ($lines as $i => $line) {
                if (preg_match(self::LOGIN, $line) === 1) {
                    $loginLine = $i;
                    break;
                }
            }
            if ($loginLine === null || preg_match(self::REGENERATE, $context->files->phpText($file)) === 1
                || preg_match('/\bclass\s+(\w+)/', $context->files->phpText($file), $cm) !== 1) {
                continue;
            }
            $users ??= $context->files->listAll(['app', 'routes'], ['.php']);
            $hint = '/\b'.preg_quote($cm[1], '/').'\s+\$/';
            $regenerated = false;
            foreach ($users as $user) {
                if ($user === $file) {
                    continue;
                }
                $text = $context->files->phpText($user);
                if (str_contains($text, $cm[1]) && preg_match($hint, $text) === 1 && preg_match(self::REGENERATE, $text) === 1) {
                    $regenerated = true;
                    break;
                }
            }
            if (! $regenerated) {
                $out[] = $this->finding(
                    Severity::Low,
                    'This form request logs the user in, and no code that type-hints it calls session()->regenerate(). Laravel\'s session guard regenerates the session at login, so this is a defense-in-depth hint for a custom stateful guard (--strict only).',
                    'Call $request->session()->regenerate() in the controller or action that uses this request, right after authenticate().',
                    $file,
                    $loginLine + 1,
                    $context->files->lines($file)[$loginLine] ?? $lines[$loginLine],
                );
            }
        }

        return $out;
    }

    private static function isFormRequest(string $file): bool
    {
        return str_contains($file, 'Http/Requests/');
    }
}
