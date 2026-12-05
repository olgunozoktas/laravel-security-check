<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Closure;
use Illuminate\Routing\Route;
use ReflectionClass;
use ReflectionFunction;
use Throwable;

/** Password-reset, OTP, and magic-link POST endpoints without throttle middleware allow brute-force guessing and email/SMS flooding. */
final class SensitiveEndpointThrottle extends BaseCheck
{
    private const RATE_LIMITER = '/RateLimiter::(?:tooManyAttempts|attempt|hit)\(|ensureIsNotRateLimited/';

    /** A closure body that only refuses: `fn () => abort(404)`, `function () { abort(404); }`, `abort_if(true, 404)`. */
    private const ONLY_ABORT = '/^(?:fn\s*\([^)]*\)\s*(?::\s*[\w\\\\?|]+\s*)?=>\s*(?&abort)\s*[),;]|function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?(?::\s*[\w\\\\?|]+\s*)?\{\s*(?:return\s+)?(?&abort)\s*;\s*\})'
        .'(?(DEFINE)(?<abort>(?:abort\s*\(|abort_if\s*\(\s*true\s*,|abort_unless\s*\(\s*false\s*,)\s*(?:403|404|405|410)\b[^)]*\)))/i';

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
            if ($this->closureIsSafe($route, $base, $context)) {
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

        return preg_match(self::RATE_LIMITER, $context->files->phpText($rel)) === 1;
    }

    /**
     * A route closure in an app file that only aborts (the feature is off) or that calls the rate limiter itself. Its
     * body is read from the app's masked source; a closure in another place (vendor, eval) stays reported.
     */
    private function closureIsSafe(Route $route, string $base, Context $context): bool
    {
        $uses = $route->getAction('uses');
        if (! $uses instanceof Closure) {
            return false;
        }
        try {
            $fn = new ReflectionFunction($uses);
        } catch (Throwable) {
            return false;
        }
        $path = $fn->getFileName();
        if (! is_string($path) || ! str_starts_with($path, $base) || $fn->getStartLine() === false || $fn->getEndLine() === false) {
            return false;
        }
        $lines = $context->files->phpLines(substr($path, strlen($base)));
        $text = implode("\n", array_slice($lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1));
        if (preg_match('/\b(?:fn|function)\s*\(/', $text, $m, PREG_OFFSET_CAPTURE) !== 1) {
            return false;
        }
        $body = substr($text, $m[0][1]);

        return preg_match(self::ONLY_ABORT, $body) === 1 || preg_match(self::RATE_LIMITER, $body) === 1;
    }
}
