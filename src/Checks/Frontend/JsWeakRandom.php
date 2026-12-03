<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Predictable Math.random() used to generate tokens, secrets, nonces, passwords, OTPs, salts or session IDs. */
final class JsWeakRandom extends FrontendCheck implements FileCheck
{
    private const SECRET_CTX = '/\w*(?:token|secret|password|passwd|nonce|csrf|otp|pin|salt|api_?key|session_?id|auth_?code|recovery|verify_?code|reset_?code|state_?key)\w*/i';

    public function files(Context $context): array
    {
        return $context->frontendFiles();
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), 'Math.random(')) {
            return [];
        }
        $raw = $context->files->lines($file);
        $out = [];
        foreach ($context->files->jsLines($file) as $i => $line) {
            if (str_contains($line, 'Math.random(') && preg_match(self::SECRET_CTX, $line) === 1) {
                $out[] = $this->finding(Severity::Medium, 'Math.random() is not cryptographically secure and must not be used for tokens, secrets, nonces or codes.', 'Use crypto.randomUUID() or crypto.getRandomValues(new Uint8Array(32)) instead.', $file, $i + 1, $raw[$i] ?? $line);
            }
        }

        return $out;
    }
}
