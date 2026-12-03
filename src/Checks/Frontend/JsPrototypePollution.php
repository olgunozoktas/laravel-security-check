<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Unsafe JS/TS deep merges or direct __proto__/constructor.prototype writes allow prototype pollution across the runtime. */
final class JsPrototypePollution extends FrontendCheck implements FileCheck
{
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
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, '__proto__')
            && ! str_contains($rawText, 'prototype')
            && ! str_contains($rawText, 'merge')
            && ! str_contains($rawText, 'assign')) {
            return [];
        }

        $lines = $context->files->jsLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            $ln = $i + 1;
            $code = $rawLines[$i] ?? $line;

            // Direct mutation of __proto__ or constructor.prototype.
            if (preg_match('/(?:\.__proto__|\[\s*[\'"]__proto__[\'"]\s*\]|\.(?:constructor\.prototype|prototype\s*\[\s*[^\]]+\]))\s*=(?!=)/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'Direct write to __proto__ or prototype mutates Object.prototype globally (prototype pollution risk).',
                    'Use Object.create(null) or Map for dynamic key-value dictionaries and reject __proto__, constructor, and prototype keys.',
                    $file,
                    $ln,
                    $code,
                );

                continue;
            }

            // Deep merge of untrusted JSON.parse() or URLSearchParams/location/hash data without key filtering.
            if (preg_match('/\b(?:_\.merge|lodash\.merge|deepmerge|mergeDeep|extend\s*\(\s*true)\s*\([^;\n]*(?:JSON\.parse|URLSearchParams|searchParams|location\.(?:search|hash)|req\.body|req\.query)/i', $line) === 1) {
                $window = implode("\n", array_slice($lines, max(0, $i - 5), 11));
                if (preg_match('/(?:!==?|===?)\s*[\'"]__proto__[\'"]|hasOwnProperty|Object\.hasOwn/i', $window) !== 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Deep-merging untrusted parsed JSON or URL parameters without blocking __proto__/constructor/prototype keys enables prototype pollution.',
                        'Validate input against an explicit schema (Zod/Valibot) or strip __proto__, constructor, and prototype keys before merging.',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        return $out;
    }
}
