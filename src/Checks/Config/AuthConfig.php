<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Authentication, hashing, encryption cipher, Sanctum token expiration and local storage disk root checks. */
final class AuthConfig extends BaseCheck
{
    private const SAFE_CIPHERS = ['AES-256-CBC', 'AES-256-GCM', 'AES-128-CBC', 'AES-128-GCM'];

    public function group(): string { return 'config'; }

    public function run(Context $context): array
    {
        $out = [];

        $cipher = $context->config('app.cipher');
        if (is_string($cipher) && $cipher !== '' && ! in_array(strtoupper($cipher), self::SAFE_CIPHERS, true)) {
            $out[] = $this->finding(
                Severity::High,
                "app.cipher is set to \"$cipher\": use an authenticated/modern AES cipher.",
                'Set \'cipher\' => \'AES-256-CBC\' (or \'AES-256-GCM\') in config/app.php.',
                'config/app.php',
            );
        }

        // Laravel's phpunit.xml sets BCRYPT_ROUNDS=4 to make tests fast: a scan in the testing environment reads that
        // value, which no live server uses.
        $rounds = $context->config('hashing.bcrypt.rounds');
        if ($context->environment() !== 'testing' && is_numeric($rounds) && (int) $rounds > 0 && (int) $rounds < 10) {
            $out[] = $this->finding(
                Severity::Medium,
                "hashing.bcrypt.rounds is {$rounds}: low bcrypt cost makes offline password cracking dramatically faster.",
                'Set BCRYPT_ROUNDS to at least 12 (minimum 10) in config/hashing.php.',
                'config/hashing.php',
            );
        }

        $passwords = $context->config('auth.passwords');
        if (is_array($passwords)) {
            foreach ($passwords as $broker => $cfg) {
                if (! is_array($cfg)) {
                    continue;
                }
                if (array_key_exists('throttle', $cfg) && is_numeric($cfg['throttle']) && (int) $cfg['throttle'] === 0) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        "Password reset broker \"$broker\" has throttle set to 0: attackers can flood password reset emails.",
                        'Set \'throttle\' => 60 (seconds) in config/auth.php.',
                        'config/auth.php',
                    );
                }
            }
        }

        $sanctum = $context->config('sanctum');
        if (is_array($sanctum) && array_key_exists('expiration', $sanctum) && $sanctum['expiration'] === null) {
            $out[] = $this->finding(
                Severity::Low,
                'sanctum.expiration is null: leaked Sanctum personal access tokens stay valid indefinitely.',
                'Set \'expiration\' in config/sanctum.php to a finite lifetime in minutes, or revoke tokens explicitly.',
                'config/sanctum.php',
            );
        }

        $localRoot = (string) $context->config('filesystems.disks.local.root', '');
        $publicRoot = rtrim($context->base(), '/').'/public';
        if ($localRoot !== '' && (rtrim($localRoot, '/') === $publicRoot || str_starts_with($localRoot, $publicRoot.'/'))) {
            $out[] = $this->finding(
                Severity::High,
                "The private \"local\" filesystem disk is rooted inside public/ ($localRoot): private uploads become publicly downloadable.",
                'Point filesystems.disks.local.root to storage_path(\'app/private\').',
                'config/filesystems.php',
            );
        }

        return $out;
    }
}
