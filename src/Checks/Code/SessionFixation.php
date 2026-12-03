<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Manual Auth::login()/attempt() without session()->regenerate() (session fixation) or Auth::logout() without session invalidation. */
final class SessionFixation extends BaseFileCheck
{
    public function group(): string { return 'code'; }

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

        $hasRegenerate = preg_match('/session\s*\(\s*\)->regenerate\s*\(|->session\s*\(\s*\)->regenerate\s*\(|Session::regenerate\s*\(/', $text) === 1;
        $hasInvalidate = preg_match('/session\s*\(\s*\)->invalidate\s*\(|->session\s*\(\s*\)->invalidate\s*\(|Session::invalidate\s*\(/', $text) === 1
            || ($hasRegenerate && preg_match('/session\s*\(\s*\)->flush\s*\(|->session\s*\(\s*\)->flush\s*\(|Session::flush\s*\(/', $text) === 1);
        // A form request (the starter kits' LoginRequest) only checks the credentials: its controller regenerates the session.
        $formRequest = str_contains($file, 'Http/Requests/');

        foreach ($lines as $i => $line) {
            $ln = $i + 1;
            $code = $rawLines[$i] ?? $line;

            if (! $hasRegenerate && ! $formRequest && preg_match('/(?:Auth::(?:guard\([^)]*\)\s*->\s*)?|auth\([^)]*\)\s*->\s*)(?:login|loginUsingId|attempt)\s*\(/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Authentication call without session()->regenerate(): an attacker who planted a session ID before login can hijack the authenticated session (session fixation).',
                    'Call $request->session()->regenerate() (or session()->regenerate()) immediately after authenticating the user.',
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
}
