<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Wildcard trusted proxies (`trustProxies(at: '*')` / `$proxies = '*'`) allow IP spoofing unless strictly behind an enforcing proxy. */
final class TrustedProxies extends BaseCheck
{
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
            foreach ($masked as $i => $line) {
                if (preg_match('/trustProxies\s*\([^)]*at\s*:\s*[\'"]\*[\'"]|\$proxies\s*=\s*[\'"]\*[\'"]/', $line) === 1) {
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
