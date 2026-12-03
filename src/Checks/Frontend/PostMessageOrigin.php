<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Cross-window postMessage security: message listeners without event.origin checks and postMessage(..., '*') leaking sensitive data. */
final class PostMessageOrigin extends FrontendCheck implements FileCheck
{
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
        if (! str_contains($rawText, 'postMessage') && ! str_contains($rawText, 'message')) {
            return [];
        }
        $raw = $context->files->lines($file);
        $out = [];

        if (str_ends_with($file, '.blade.php')) {
            foreach ($this->bladeScripts($context, $file) as [$script, $offset]) {
                $this->scanLines($file, explode("\n", $script), $raw, $offset, $out);
            }

            return $out;
        }

        $this->scanLines($file, $context->files->jsLines($file), $raw, 0, $out);

        return $out;
    }

    /**
     * @param  list<string>  $masked
     * @param  list<string>  $raw
     * @param  list<\Olgun\SecurityCheck\Finding>  $out
     */
    private function scanLines(string $file, array $masked, array $raw, int $offset, array &$out): void
    {
        $count = count($masked);
        for ($i = 0; $i < $count; $i++) {
            $line = $masked[$i];
            $ln = $offset + $i + 1;
            $rawLine = $raw[$ln - 1] ?? $line;

            if (preg_match('/addEventListener\s*\(\s*[\'"]message[\'"]\s*,/', $line) === 1) {
                $window = implode("\n", array_slice($masked, $i, 18));
                if (preg_match('/\.origin\b|origin\s*(?:===|!==|==|!=)|allowedOrigins/i', $window) !== 1) {
                    $out[] = $this->finding(Severity::Medium, 'window message listener does not verify event.origin: any third-party site or iframe can forge postMessage payloads.', 'Check `if (event.origin !== window.location.origin) return;` (or against an exact origin allow-list) at the top of the handler.', $file, $ln, $rawLine);
                }
            }
            if (preg_match('/\.postMessage\s*\(([^;]+),\s*[\'"]\*[\'"]\s*\)/', $line, $m) === 1) {
                $sensitive = preg_match('/\b(?:token|secret|password|auth|session|jwt|credential|email|user|key|cookie)\b/i', $m[1]) === 1;
                $out[] = $this->finding($sensitive ? Severity::Medium : Severity::Low, $sensitive ? 'postMessage() sends sensitive data with wildcard targetOrigin "*": any cross-origin frame can intercept it.' : 'postMessage() uses wildcard targetOrigin "*": confirm no sensitive data is sent.', 'Specify the exact target origin (e.g. window.location.origin or "https://app.example.com") instead of "*".', $file, $ln, $rawLine);
            }
        }
    }
}
