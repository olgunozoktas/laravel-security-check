<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Throwable;

/** Password reset links built from the request's Host header: no trusted hosts and no fixed root URL (host header poisoning). */
final class TrustedHosts extends BaseCheck
{
    private const RESET_ROUTE_NAMES = ['password.email', 'password.reset', 'password.request'];

    private const RESET_URI = '/(?:^|\/)(?:forgot-password|password\/email|reset-password|password\/reset)(?:\/|$)/i';

    /** The app's route files and Fortify config when the router is not loaded: a reset route or the Fortify feature. */
    private const RESET_SOURCE = '/[\'"]password\.(?:email|reset|request)[\'"]|[\'"]\/?(?:forgot-password|reset-password|password\/(?:email|reset))\b|Features::resetPasswords\s*\(|\bAuth::routes\s*\((?![^)]*[\'"]reset[\'"]\s*=>\s*false)/';

    /** Each way to stop a Host header from reaching the reset link. */
    private const FIX = '/->trustHosts\s*\(|\\\\?TrustHosts::class|\bURL::(?:forceRootUrl|useOrigin)\s*\(|\burl\s*\(\s*\)\s*->\s*(?:forceRootUrl|useOrigin)\s*\(|ResetPassword::createUrlUsing\s*\(/';

    public function group(): string { return 'config'; }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['bootstrap/', 'app/Http/', 'app/Providers/', 'routes/', 'config/fortify.php']);
    }

    public function run(Context $context): array
    {
        if (! $this->hasPasswordReset($context) || $this->hasFix($context)) {
            return [];
        }

        return [$this->finding(
            Severity::Low,
            'Password reset links are built from the request\'s Host header: no trusted hosts and no fixed root URL. When the web server accepts any Host, an attacker can send a reset email whose link points to the attacker\'s host and steal the token.',
            'Add $middleware->trustHosts() in bootstrap/app.php (Laravel 11+), or enable the TrustHosts middleware, or call URL::forceRootUrl(config(\'app.url\')) in a service provider; also make the web server reject unknown hosts.',
            'bootstrap/app.php',
        )];
    }

    private function hasPasswordReset(Context $context): bool
    {
        try {
            foreach ($context->router()->getRoutes()->getRoutes() as $route) {
                if (in_array($route->getName(), self::RESET_ROUTE_NAMES, true) || preg_match(self::RESET_URI, $route->uri()) === 1) {
                    return true;
                }
            }
        } catch (Throwable) {
            // No router: read the files below.
        }
        foreach ([...$context->files->listAll(['routes'], ['.php']), 'config/fortify.php'] as $file) {
            if ($context->files->exists($file) && preg_match(self::RESET_SOURCE, $context->files->phpText($file)) === 1) {
                return true;
            }
        }

        return false;
    }

    private function hasFix(Context $context): bool
    {
        $files = ['bootstrap/app.php', 'app/Http/Kernel.php', ...$context->files->listAll(['app/Providers'], ['.php'])];
        foreach ($files as $file) {
            if ($context->files->exists($file) && preg_match(self::FIX, $context->files->phpText($file)) === 1) {
                return true;
            }
        }

        return false;
    }
}
