<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Wildcard trusted proxies (`trustProxies(at: '*')` / `$proxies = '*'`) allow IP spoofing unless strictly behind an enforcing proxy. */
final class TrustedProxies extends BaseCheck
{
    private const SPOOFABLE_HEADERS = '/HEADER_(?:FORWARDED\b|X_FORWARDED_(?:FOR|HOST|ALL|AWS_ELB|TRAEFIK))/';
    private const SAFE_HEADERS = '/HEADER_X_FORWARDED_(?:PORT|PROTO|PREFIX)/';

    public function group(): string { return 'config'; }

    public function run(Context $context): array
    {
        $out = [];
        foreach (['bootstrap/app.php', 'app/Http/Middleware/TrustProxies.php'] as $file) {
            if (! $context->files->exists($file)) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);
            $full = $context->files->phpText($file);
            foreach ($masked as $i => $line) {
                $isCall = false;
                $isProp = false;
                if (preg_match('/trustProxies\s*\(/', $line) === 1) {
                    $window = implode("\n", array_slice($masked, $i, 6));
                    if (preg_match('/trustProxies\s*\(([^)]*)\)/s', $window, $m) === 1
                        && preg_match('/\bat\s*:\s*[\'"]\*[\'"]/', $m[1]) === 1) {
                        // Explicit safe header bitmask excluding IP/Host headers (e.g. PORT | PROTO only) cannot spoof IP or Host.
                        if (preg_match('/\bheaders\s*:/', $m[1]) === 1
                            && preg_match(self::SAFE_HEADERS, $m[1]) === 1
                            && preg_match(self::SPOOFABLE_HEADERS, $m[1]) !== 1) {
                            continue;
                        }
                        $isCall = true;
                    }
                } elseif (preg_match('/\$proxies\s*=\s*[\'"]\*[\'"]/', $line) === 1) {
                    if (preg_match('/\$headers\s*=/', $full) === 1
                        && preg_match(self::SAFE_HEADERS, $full) === 1
                        && preg_match(self::SPOOFABLE_HEADERS, $full) !== 1) {
                        continue;
                    }
                    $isProp = true;
                }
                if ($isCall || $isProp) {
                    $out[] = $this->finding(
                        Severity::Low,
                        'Trusted proxies accepts every proxy (*): any client reaching the app directly can spoof X-Forwarded-For (bypassing rate limiters) and X-Forwarded-Host (poisoning password reset links).',
                        'Restrict trusted proxies to your load balancer/CDN CIDR ranges, or confirm the app server blocks direct non-proxy traffic at the firewall.',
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
