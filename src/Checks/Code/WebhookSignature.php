<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use ReflectionClass;
use Throwable;

/** Webhook POST routes without signature verification middleware or HMAC/SDK signature checks allow forged events. */
final class WebhookSignature extends BaseCheck
{
    private const VERIFY_MW = '/webhook|signature|signed|verify|stripe|paddle|github|shopify|twilio|slack/i';

    private const VERIFY_CODE = '/hash_equals\s*\(|constructEvent\s*\(|verifyHeader\s*\(|hasValidSignature|hash_hmac\s*\(|VerifyWebhook|WebhookSignature|verifySignature\s*\(|isValidSignature\s*\(|(?:::|->)verifies\s*\(|openssl_verify\s*\(|sodium_crypto_sign_verify/i';

    public function group(): string { return 'code'; }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['routes/', 'bootstrap/', 'app/Http/Controllers/']);
    }

    public function run(Context $context): array
    {
        $out = [];
        $base = $context->base().'/';

        foreach ($context->router()->getRoutes()->getRoutes() as $route) {
            if (array_intersect($route->methods(), ['POST', 'PUT', 'PATCH']) === []) {
                continue;
            }
            $uri = ltrim($route->uri(), '/');
            if (! str_contains(strtolower($uri), 'webhook')) {
                continue;
            }
            // Skip if protected by webhook/signature middleware.
            $middleware = array_filter($route->gatherMiddleware(), 'is_string');
            $hasVerifyMw = false;
            foreach ($middleware as $mw) {
                if (preg_match(self::VERIFY_MW, $mw) === 1 && ! str_contains($mw, 'VerifyCsrfToken')) {
                    $hasVerifyMw = true;
                    break;
                }
            }
            if ($hasVerifyMw) {
                continue;
            }

            $action = $route->getActionName();
            if ($action === 'Closure') {
                continue;
            }
            $class = explode('@', $action)[0];
            if (! class_exists($class)) {
                continue;
            }
            try {
                $fileName = (new ReflectionClass($class))->getFileName();
            } catch (Throwable) {
                continue;
            }
            if (! is_string($fileName) || ! str_starts_with($fileName, $base)) {
                continue;
            }
            $rel = substr($fileName, strlen($base));
            if (str_starts_with($rel, 'vendor/')) {
                continue; // First-party/third-party package controllers (e.g. Cashier) verify their own signatures.
            }
            if (preg_match(self::VERIFY_CODE, $context->files->phpText($rel)) === 1) {
                continue;
            }

            $out[] = $this->finding(
                Severity::High,
                "Webhook route /{$uri} ({$action}) has no signature verification middleware or HMAC/SDK check in {$rel}.",
                'Verify the provider\'s webhook signature (using hash_equals() / provider SDK verifyHeader() or dedicated verification middleware) before processing the payload.',
                $rel,
            );
        }

        return $out;
    }
}
