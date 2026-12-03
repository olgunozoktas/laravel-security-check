<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Zustand/Redux/Pinia state persistence storing auth tokens, JWTs, passwords or secrets into browser localStorage. */
final class StorePersistSecrets extends FrontendCheck implements FileCheck
{
    private const SECRET_FIELDS = '/\b(?:access_?token|refresh_?token|auth_?token|id_?token|bearer_?token|jwt|api_?key|secret|password|private_?key|credentials)\b/i';

    public function applies(Context $context): bool
    {
        return $context->frontendFiles() !== [];
    }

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
        $raw = $context->files->text($file);
        if (preg_match('/\bpersist\s*\(|persistReducer\s*\(|persist\s*:\s*true/', $raw) !== 1) {
            return [];
        }
        $text = $context->files->jsText($file);
        if (preg_match(self::SECRET_FIELDS, $text) !== 1) {
            return [];
        }

        $masked = $context->files->jsLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            if (preg_match('/\bpersist\s*\(|\bpersistReducer\s*\(|\bpersist\s*:\s*true\b/', $line) !== 1) {
                continue;
            }
            $window = implode("\n", array_slice($masked, max(0, $i - 8), 32));
            if (preg_match(self::SECRET_FIELDS, $window) !== 1) {
                continue;
            }
            // If redux-persist explicitly blacklists or Zustand partialize omits secrets, keep signal crisp.
            if (preg_match('/blacklist\s*:\s*\[[^\]]*(?:token|auth|secret|password)/i', $window) === 1) {
                continue;
            }
            $out[] = $this->finding(
                Severity::Medium,
                'Client store persistence (Zustand/Redux/Pinia persist) appears to serialize auth tokens, secrets or credentials to browser storage.',
                'Exclude secrets via partialize / blacklist / paths, and keep authentication in HttpOnly Secure cookies (Sanctum SPA auth).',
                $file,
                $i + 1,
                $rawLines[$i] ?? $line,
            );
        }

        return $out;
    }
}
