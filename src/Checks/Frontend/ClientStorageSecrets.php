<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Storing auth tokens, JWTs, passwords or secrets in localStorage, sessionStorage or JS-writable document.cookie. */
final class ClientStorageSecrets extends FrontendCheck implements FileCheck
{
    private const KEY_NAMES = '(?:auth_?token|access_?token|refresh_?token|id_?token|bearer_?token|jwt|token|secret|password|passwd|api_?key|private_?key|session_?id|credentials?)';

    private const STORAGE_WRITE = '/\b(?:localStorage|sessionStorage)(?:\.setItem\s*\(\s*[\'"`][^\'"`]*'.self::KEY_NAMES.'[^\'"`]*[\'"`]|\s*\[\s*[\'"`][^\'"`]*'.self::KEY_NAMES.'[^\'"`]*[\'"`]\s*\]\s*=|\.\w*'.self::KEY_NAMES.'\w*\s*=)/i';

    private const COOKIE_SECRET = '/\bdocument\.cookie\s*=\s*[^\n;]*'.self::KEY_NAMES.'\s*=/i';

    public function files(Context $context): array
    {
        return [...$context->frontendFiles(), ...$context->bladeFiles()];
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
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, 'localStorage') && ! str_contains($rawText, 'sessionStorage') && ! str_contains($rawText, 'document.cookie')) {
            return [];
        }
        $raw = $context->files->lines($file);
        $out = [];

        if (str_ends_with($file, '.blade.php')) {
            foreach ($this->bladeScripts($context, $file) as [$script, $offset]) {
                foreach (explode("\n", $script) as $i => $line) {
                    $ln = $offset + $i + 1;
                    $this->scanLine($file, $ln, $line, $raw[$ln - 1] ?? $line, $out);
                }
            }

            return $out;
        }

        foreach ($context->files->jsLines($file) as $i => $line) {
            $this->scanLine($file, $i + 1, $line, $raw[$i] ?? $line, $out);
        }

        return $out;
    }

    /** @param list<\Olgun\SecurityCheck\Finding> $out */
    private function scanLine(string $file, int $line, string $masked, string $raw, array &$out): void
    {
        if (preg_match(self::STORAGE_WRITE, $masked) === 1) {
            $out[] = $this->finding(Severity::Medium, 'A secret, token or password is stored in localStorage/sessionStorage: any XSS script on the origin can exfiltrate it.', 'Use HttpOnly, Secure, SameSite cookies (such as Laravel Sanctum SPA cookie authentication) for session/auth tokens instead of browser Web Storage.', $file, $line, $raw);
        } elseif (preg_match(self::COOKIE_SECRET, $masked) === 1) {
            $out[] = $this->finding(Severity::Medium, 'A secret or auth token is written via document.cookie: cookies set from JavaScript can never be HttpOnly.', 'Set authentication cookies from the Laravel backend with HttpOnly, Secure and SameSite=Lax/Strict flags.', $file, $line, $raw);
        }
    }
}
