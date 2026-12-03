<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Wildcard Sanctum stateful domains or wildcard/plain-HTTP OAuth redirect URIs allow session hijacking and authorization-code interception. */
final class OauthSanctumWildcard extends BaseCheck
{
    public function group(): string { return 'config'; }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['config/sanctum.php', 'config/passport.php', 'config/services.php']);
    }

    public function run(Context $context): array
    {
        $out = [];

        $stateful = $context->config('sanctum.stateful');
        if (is_array($stateful)) {
            foreach ($stateful as $domain) {
                $d = trim((string) $domain);
                if ($d === '*' || str_contains($d, '*')) {
                    $out[] = $this->finding(
                        Severity::High,
                        "sanctum.stateful contains wildcard domain \"{$d}\": any matching or compromised subdomain receives cookie-based stateful SPA auth.",
                        'List exact trusted SPA hostnames in SANCTUM_STATEFUL_DOMAINS instead of wildcards.',
                        'config/sanctum.php',
                    );
                }
            }
        }

        $services = $context->config('services');
        if (is_array($services)) {
            foreach ($services as $provider => $cfg) {
                if (! is_array($cfg) || ! isset($cfg['redirect']) || ! is_string($cfg['redirect'])) {
                    continue;
                }
                $redirect = trim($cfg['redirect']);
                if ($redirect === '*' || str_contains($redirect, '*')) {
                    $out[] = $this->finding(
                        Severity::High,
                        "services.{$provider}.redirect contains a wildcard (\"{$redirect}\"): OAuth tokens or auth codes can be redirected to attacker domains.",
                        'Configure an exact HTTPS callback URI for every OAuth provider.',
                        'config/services.php',
                    );
                } elseif ($context->production() && str_starts_with(strtolower($redirect), 'http://') && ! preg_match('/^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?(?:\/|$)/i', $redirect)) {
                    $out[] = $this->finding(
                        Severity::High,
                        "services.{$provider}.redirect uses plain HTTP in production (\"{$redirect}\"): OAuth authorization codes can be intercepted in transit.",
                        'Use https:// for all production OAuth redirect URIs.',
                        'config/services.php',
                    );
                }
            }
        }

        return $out;
    }
}
