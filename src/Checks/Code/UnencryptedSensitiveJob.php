<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Queued jobs storing secrets, passwords, tokens or card data without implementing ShouldBeEncrypted persist plaintext in Redis/DB queues. */
final class UnencryptedSensitiveJob extends BaseFileCheck
{
    private const SENSITIVE_PROP = '/(?:public|protected|private)\s+(?:readonly\s+)?(?:\??[\w\\\\|]+\s+)?\$(\w*(?:password|passwd|secret|api_?key|access_?token|refresh_?token|private_?key|webhook_?secret|credit_?card|card_?number|cvv|ssn)\w*)/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app/Jobs'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $raw = $context->files->text($file);
        if (! str_contains($raw, 'ShouldQueue') || str_contains($raw, 'ShouldBeEncrypted')) {
            return [];
        }
        $text = $context->files->phpText($file);
        if (! preg_match('/\bimplements\b[^{]*\bShouldQueue\b/', $text) || preg_match('/\bShouldBeEncrypted\b/', $text) === 1) {
            return [];
        }

        $rawLines = $context->files->lines($file);
        $out = [];
        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match(self::SENSITIVE_PROP, $line, $m) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    "Queued job holds sensitive property \${$m[1]} without implementing ShouldBeEncrypted: payloads are serialized in plaintext in Redis or the jobs table.",
                    'Implement Illuminate\\Contracts\\Queue\\ShouldBeEncrypted (or pass only an ID and fetch the encrypted secret inside handle()).',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
