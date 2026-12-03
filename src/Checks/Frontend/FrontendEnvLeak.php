<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Secret-named VITE_*, MIX_*, NEXT_PUBLIC_*, NUXT_PUBLIC_* or REACT_APP_* environment variables are bundled into public browser JS. */
final class FrontendEnvLeak extends FrontendCheck
{
    private const PUBLIC_ENV = '/\b((?:VITE|MIX|NEXT_PUBLIC|NUXT_PUBLIC|REACT_APP)_[A-Z0-9_]+)\b/';

    private const SECRET_HINT = '/(?:SECRET|PRIVATE|PASSWORD|PASSWD|DB_PASS|SERVICE_ROLE|MASTER_KEY|ENCRYPTION_KEY|SIGNING_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|WEBHOOK_SECRET|STRIPE_SK|AWS_SECRET|API_SECRET|CLIENT_SECRET|_APP_KEY$)/';

    private const SAFE_PUBLIC_HINT = '/(?:PUBLISHABLE|PUBLIC|SITE_KEY|PUSHER_APP_KEY|REVERB_APP_KEY|ABLY_KEY|TURNSTILE|RECAPTCHA|ANALYTICS|POSTHOG|SENTRY_DSN)/';

    public function applies(Context $context): bool
    {
        return $context->hasFrontend() || $context->files->exists('.env.example') || $context->files->exists('vite.config.js') || $context->files->exists('vite.config.ts');
    }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->frontendFiles();
        foreach (['.env.example', 'vite.config.js', 'vite.config.ts', 'vite.config.mjs'] as $rootFile) {
            if ($context->files->exists($rootFile)) {
                $files[] = $rootFile;
            }
        }

        $seen = [];
        foreach ($files as $file) {
            $lines = str_ends_with($file, '.env.example') ? $context->files->lines($file) : $context->files->jsLines($file);
            $raw = $context->files->lines($file);

            foreach ($lines as $i => $line) {
                if (preg_match_all(self::PUBLIC_ENV, $line, $matches) === 0) {
                    continue;
                }
                foreach (array_unique($matches[1]) as $var) {
                    if (preg_match(self::SAFE_PUBLIC_HINT, $var) === 1) {
                        continue;
                    }
                    if (preg_match(self::SECRET_HINT, $var) !== 1) {
                        continue;
                    }
                    $key = $file.':'.($i + 1).':'.$var;
                    if (isset($seen[$key])) {
                        continue;
                    }
                    $seen[$key] = true;
                    $out[] = $this->finding(
                        Severity::High,
                        "Environment variable {$var} looks like a secret, but its prefix exposes it in the public client-side JS bundle.",
                        'Remove the VITE_/MIX_/NEXT_PUBLIC_/REACT_APP_ prefix, keep the secret strictly server-side in Laravel config(), and proxy calls through a backend route.',
                        $file,
                        $i + 1,
                        $raw[$i] ?? $line,
                    );
                }
            }
        }

        return $out;
    }
}
