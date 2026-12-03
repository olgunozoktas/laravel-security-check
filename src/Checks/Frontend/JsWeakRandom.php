<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Predictable Math.random() used to generate tokens, secrets, nonces, passwords, OTPs, salts or session IDs. */
final class JsWeakRandom extends FrontendCheck
{
    private const SECRET_CTX = '/\w*(?:token|secret|password|passwd|nonce|csrf|otp|pin|salt|api_?key|session_?id|auth_?code|recovery|verify_?code|reset_?code|state_?key)\w*/i';

    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->frontendFiles() as $file) {
            $masked = $context->files->jsLines($file);
            $raw = $context->files->lines($file);
            foreach ($masked as $i => $line) {
                if (str_contains($line, 'Math.random(') && preg_match(self::SECRET_CTX, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Math.random() is not cryptographically secure and must not be used for tokens, secrets, nonces or codes.',
                        'Use crypto.randomUUID() or crypto.getRandomValues(new Uint8Array(32)) instead.',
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
