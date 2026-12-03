<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Filament admin panels require User to implement FilamentUser and canAccessPanel(); without it, any authenticated user can access production panels. */
final class FilamentAdminAccess extends BaseCheck
{
    public function group(): string { return 'code'; }

    public function applies(Context $context): bool
    {
        return in_array('filament/filament', $context->requiredPackages(), true)
            || $context->files->exists('vendor/filament/filament')
            || $context->files->listAll(['app/Providers/Filament'], ['.php']) !== [];
    }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['app/Models/', 'app/Providers/Filament/', 'composer.json']);
    }

    public function run(Context $context): array
    {
        $userFile = $this->resolveUserModelPath($context);
        if ($userFile === null || ! $context->files->exists($userFile)) {
            return [];
        }

        $text = $context->files->phpText($userFile);
        $implements = preg_match('/\bimplements\b[^{]*\bFilamentUser\b/s', $text) === 1;
        $hasMethod = preg_match('/\bfunction\s+canAccessPanel\s*\(/', $text) === 1;

        if (! $implements || ! $hasMethod) {
            return [$this->finding(
                Severity::High,
                "Filament is installed, but {$userFile} does not implement FilamentUser::canAccessPanel(): in production Filament denies or misconfigures panel authorization unless explicitly gated.",
                'Implement Filament\Models\Contracts\FilamentUser on your User model and enforce role/email authorization inside canAccessPanel(Panel $panel): bool.',
                $userFile,
            )];
        }

        // Catch `canAccessPanel(...) { return true; }` unconditional allow.
        if (preg_match('/function\s+canAccessPanel\s*\([^)]*\)[^{]*\{\s*return\s+true\s*;\s*\}/s', $text, $m, PREG_OFFSET_CAPTURE) === 1) {
            $line = substr_count(substr($text, 0, (int) $m[0][1]), "\n") + 1;

            return [$this->finding(
                Severity::High,
                'canAccessPanel() unconditionally returns true: every authenticated user can enter the Filament admin panel.',
                'Check an explicit admin role, permission, or verified email allow-list inside canAccessPanel().',
                $userFile,
                $line,
                $context->files->line($userFile, $line),
            )];
        }

        return [];
    }

    private function resolveUserModelPath(Context $context): ?string
    {
        $model = (string) $context->config('auth.providers.users.model', 'App\\Models\\User');
        if (str_starts_with($model, 'App\\')) {
            $rel = 'app/'.str_replace('\\', '/', substr($model, 4)).'.php';
            if ($context->files->exists($rel)) {
                return $rel;
            }
        }

        return $context->files->exists('app/Models/User.php') ? 'app/Models/User.php' : null;
    }
}
