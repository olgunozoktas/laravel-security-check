<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** extract() without EXTR_SKIP or 1-argument parse_str() lets untrusted input overwrite local PHP variables. */
final class VariableOverwrite extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/\b(?:extract|parse_str)\s*\(/', $context->files->text($file)) !== 1) {
            return [];
        }
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match('/\bfunction\s+(?:extract|parse_str)\s*\(/i', $line) === 1) {
                continue;
            }
            $ln = $i + 1;
            $code = $rawLines[$i] ?? $line;

            if (preg_match('/(?<![\w>:$])extract\s*\(/', $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                $args = $this->callArgs($line, (int) $m[0][1] + strlen($m[0][0]) - 1);
                if ($args !== null && ! str_contains($args, 'EXTR_SKIP')) {
                    $fromReq = preg_match('/\$request\b|request\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/', $args) === 1;
                    $out[] = $this->finding(
                        $fromReq ? Severity::High : Severity::Medium,
                        'extract() without EXTR_SKIP can overwrite existing local PHP variables (such as authorization flags or paths).',
                        'Access array keys explicitly ($data[\'key\']), or pass EXTR_SKIP as the second argument.',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }

            if (preg_match('/(?<![\w>:$])parse_str\s*\(/', $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                $args = $this->callArgs($line, (int) $m[0][1] + strlen($m[0][0]) - 1);
                if ($args !== null && trim($args) !== '' && ! $this->hasTopLevelComma($args)) {
                    $out[] = $this->finding(
                        Severity::High,
                        'parse_str() without a second output array argument writes parsed query parameters directly into local variables.',
                        'Always pass an output array: parse_str($query, $parsed);',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        return $out;
    }

    private function callArgs(string $line, int $openParenPos): ?string
    {
        $len = strlen($line);
        $depth = 0;
        for ($i = $openParenPos; $i < $len; $i++) {
            $ch = $line[$i];
            if ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth--;
                if ($depth === 0) {
                    return substr($line, $openParenPos + 1, $i - $openParenPos - 1);
                }
            }
        }

        return null;
    }

    private function hasTopLevelComma(string $args): bool
    {
        $depth = 0;
        $len = strlen($args);
        for ($i = 0; $i < $len; $i++) {
            $ch = $args[$i];
            if ($ch === '(' || $ch === '[') {
                $depth++;
            } elseif ($ch === ')' || $ch === ']') {
                $depth = max(0, $depth - 1);
            } elseif ($ch === ',' && $depth === 0) {
                return true;
            }
        }

        return false;
    }
}
