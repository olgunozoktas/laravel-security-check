<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** HTTP security headers (CSP, X-Frame-Options, HSTS, X-Content-Type-Options) and unsafe CSP directives. */
final class SecurityHeaders extends BaseCheck
{
    private const HEADER_PACKAGES = [
        'spatie/laravel-csp',
        'bepsvpt/secure-headers',
        'treblle/security-headers',
    ];

    public function group(): string { return 'config'; }

    public function run(Context $context): array
    {
        $out = [];
        $dirs = ['app/Http/Middleware', 'bootstrap', 'config'];
        // listAll() for the evidence: under --diff a header set in an unchanged file still counts. The CSP findings
        // stay on the scanned files (list()), so a diff scan reports only the changed files.
        $scanned = array_flip($context->files->list($dirs, ['.php']));
        $foundAnyHeader = false;

        foreach ($context->files->listAll($dirs, ['.php']) as $file) {
            if (! isset($scanned[$file])) {
                if (preg_match('/Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Referrer-Policy/i', $context->files->phpText($file)) === 1) {
                    $foundAnyHeader = true;
                }

                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);
            foreach ($masked as $i => $line) {
                if (preg_match('/Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|Referrer-Policy/i', $line) === 1) {
                    $foundAnyHeader = true;
                }
                if (preg_match('/Content-Security-Policy/i', $line) === 1 || str_contains(strtolower($file), 'csp')) {
                    if (preg_match('/script-src[^;\n]*unsafe-eval/i', $line) === 1) {
                        $out[] = $this->finding(
                            Severity::Medium,
                            'Content-Security-Policy script-src allows \'unsafe-eval\', which permits eval()/new Function() XSS execution.',
                            'Remove \'unsafe-eval\' from script-src (for Livewire/Alpine use csp_safe / @alpinejs/csp).',
                            $file,
                            $i + 1,
                            $raw[$i] ?? $line,
                        );
                    }
                    if (preg_match('/script-src[^;\n]*unsafe-inline/i', $line) === 1 && ! preg_match('/nonce-|sha(?:256|384|512)-|strict-dynamic/i', $line)) {
                        $out[] = $this->finding(
                            Severity::Medium,
                            'Content-Security-Policy script-src allows \'unsafe-inline\' without a nonce/hash, letting any injected <script> tag execute.',
                            'Use per-request CSP nonces (Vite::useCspNonce()) or hashes instead of \'unsafe-inline\'.',
                            $file,
                            $i + 1,
                            $raw[$i] ?? $line,
                        );
                    }
                    if (preg_match('/default-src\s+\*/i', $line) === 1) {
                        $out[] = $this->finding(
                            Severity::Medium,
                            'Content-Security-Policy sets default-src *, allowing scripts, frames and resources from any origin.',
                            'Restrict default-src to \'self\' and allow-list only required origins.',
                            $file,
                            $i + 1,
                            $raw[$i] ?? $line,
                        );
                    }
                }
            }
        }

        if (! $foundAnyHeader) {
            $required = $context->requiredPackages();
            foreach (self::HEADER_PACKAGES as $pkg) {
                if (in_array($pkg, $required, true)) {
                    $foundAnyHeader = true;
                    break;
                }
            }
        }

        if (! $foundAnyHeader && ($context->production() || $context->strict)) {
            $out[] = $this->finding(
                Severity::Low,
                'No HTTP security headers (Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security) were found in Laravel middleware or config.',
                'Add a security headers middleware (or confirm your reverse proxy / CDN sets CSP, X-Frame-Options, X-Content-Type-Options: nosniff, Referrer-Policy and HSTS).',
                'bootstrap/app.php',
            );
        }

        return $out;
    }
}
