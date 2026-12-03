<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use ReflectionClass;
use Throwable;

/** Password-reset, OTP, and magic-link POST endpoints without throttle middleware allow brute-force guessing and email/SMS flooding. */
final class SensitiveEndpointThrottle extends BaseCheck
{
    private const SENSITIVE_URI = '/(?:^|\/)(?:forgot-password|password\/email|reset-password|password\/reset|otp|verify-otp|send-otp|magic-link|send-code|email\/verification-notification)$/i';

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
            if (! in_array('POST', $route->methods(), true)) {
                continue;
            }
            $uri = ltrim($route->uri(), '/');
            if (preg_match(self::SENSITIVE_URI, $uri) !== 1) {
                continue;
            }
            if ($this->hasThrottleMiddleware($route->gatherMiddleware())) {
                continue;
            }
            if ($this->controllerUsesRateLimiter($route->getActionName(), $base, $context)) {
                continue;
            }
            $out[] = $this->finding(
                Severity::Medium,
                "POST /{$uri} has no throttle middleware or RateLimiter check: attackers can brute-force tokens/OTPs or flood outbound email/SMS.",
                'Attach ->middleware(\'throttle:6,1\') (or a named RateLimiter) to this route.',
                'routes',
            );
        }

        return $out;
    }

    /** @param list<mixed> $middleware */
    private function hasThrottleMiddleware(array $middleware): bool
    {
        foreach ($middleware as $mw) {
            if (is_string($mw) && (str_starts_with($mw, 'throttle') || str_contains($mw, 'ThrottleRequests'))) {
                return true;
            }
        }

        return false;
    }

    private function controllerUsesRateLimiter(string $action, string $base, Context $context): bool
    {
        if ($action === '' || $action === 'Closure') {
            return false;
        }
        $class = explode('@', $action)[0];
        if (! class_exists($class)) {
            return false;
        }
        try {
            $path = (new ReflectionClass($class))->getFileName();
        } catch (Throwable) {
            return false;
        }
        if (! is_string($path) || ! str_starts_with($path, $base)) {
            return false;
        }
        $rel = substr($path, strlen($base));

        return preg_match('/RateLimiter::(?:tooManyAttempts|attempt|hit)\(|ensureIsNotRateLimited/', $context->files->phpText($rel)) === 1;
    }
}
