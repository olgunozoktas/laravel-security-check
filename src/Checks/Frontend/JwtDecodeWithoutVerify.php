<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** jwt.decode() / jwtDecode() parses JWT payloads without verifying the cryptographic signature. */
final class JwtDecodeWithoutVerify extends FrontendCheck
{
    private const PATTERN = '/\b(?:jwt\.decode|jwtDecode|jwt_decode)\s*\(/';

    public function applies(Context $context): bool
    {
        return $context->frontendFiles() !== [];
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->frontendFiles() as $file) {
            $masked = $context->files->jsLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                if (preg_match(self::PATTERN, $line) !== 1) {
                    continue;
                }
                $window = implode("\n", array_slice($masked, $i, 12));
                $authzDecision = preg_match('/\b(?:isAdmin|is_admin|role|roles|permission|permissions|authorize|canAccess|allowed)\b/i', $window) === 1;
                $out[] = $this->finding(
                    $authzDecision ? Severity::Medium : Severity::Low,
                    'jwt.decode()/jwtDecode() decodes the JWT payload without verifying its signature: any client can forge claims.',
                    'Verify JWT signatures on the server with jwt.verify() / Laravel auth guards; never use client-decoded JWT claims for authorization.',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
