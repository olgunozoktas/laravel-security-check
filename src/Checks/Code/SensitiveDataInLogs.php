<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Logging raw request payloads, passwords, tokens or secrets, or placing secrets in visible Laravel Context::add(). */
final class SensitiveDataInLogs extends BaseFileCheck
{
    private const SECRET_EXPR = '/(?:\$request->(?:all|post)\s*\(\s*\)|\$request->headers->all\s*\(\s*\)|\$\w*(?:password|passwd|secret|api_?key|access_?token|refresh_?token|private_?key|credit_?card|card_?number|cvv|ssn)\w*)/i';

    private const CONTEXT_SECRET = '/\bContext::add\s*\(\s*(?:\[\s*)?[\'"][^\'"]*(?:password|passwd|secret|token|api_?key|private_?key|authorization|cookie|credit_?card|ssn)[^\'"]*[\'"]/i';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/\b(?:Log::|logger\s*\(|Context::add\s*\()/', $context->files->text($file)) !== 1) {
            return [];
        }
        $lines = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;

            if (preg_match('/(?:\bLog::(?:emergency|alert|critical|error|warning|notice|info|debug|log)|(?<![\w>:$])logger)\s*\(([^;\n]+)/', $line, $m) === 1
                && preg_match(self::SECRET_EXPR, $m[1]) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Sensitive data (full request payload, headers, password, token or secret) is written to application logs.',
                    'Log only explicit non-sensitive fields ($request->only([...])) and mask/omit passwords, tokens, authorization headers and PII.',
                    $file,
                    $ln,
                    $code,
                );
            }

            if (preg_match(self::CONTEXT_SECRET, $line) === 1) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Context::add() attaches a secret-named key to visible Laravel log context, leaking it into every log entry and queued job payload.',
                    'Avoid placing secrets in Context, or use Context::addHidden() if propagation without log output is strictly required.',
                    $file,
                    $ln,
                    $code,
                );
            }
        }

        return $out;
    }
}
