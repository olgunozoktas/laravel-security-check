<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Browser DOM XSS sinks (innerHTML, outerHTML, insertAdjacentHTML, document.write, jQuery .html()) with unsanitized dynamic values. */
final class DomXssSinks extends FrontendCheck implements FileCheck
{
    private const TAINT = '/\b(?:location\.(?:search|hash|href|pathname)|URLSearchParams|searchParams\.get|document\.(?:URL|referrer|cookie)|window\.name|event\.data)\b/';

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
        if (preg_match('/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\.html\s*\(/', $context->files->text($file)) !== 1) {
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
        $expr = null;
        $sink = null;

        if (preg_match('/\.(innerHTML|outerHTML)\s*\+?=\s*([^;\n]+)/', $masked, $m) === 1) {
            $sink = $m[1];
            $expr = trim($m[2]);
        } elseif (preg_match('/\.(insertAdjacentHTML)\s*\([^,]+,\s*([^)\n]+)\)/', $masked, $m) === 1) {
            $sink = $m[1];
            $expr = trim($m[2]);
        } elseif (preg_match('/\b(document\.write(?:ln)?)\s*\(([^)\n]+)\)/', $masked, $m) === 1) {
            $sink = $m[1];
            $expr = trim($m[2]);
        } elseif (preg_match('/(?:\$|jQuery)\s*\([^)]+\)\.(html)\s*\(([^)\n]+)\)/', $masked, $m) === 1) {
            $sink = 'jQuery.html()';
            $expr = trim($m[2]);
        }

        if ($expr === null || $expr === '' || $this->isStaticLiteral($expr) || $this->isSanitized($expr)) {
            return;
        }

        $tainted = preg_match(self::TAINT, $masked) === 1;
        $out[] = $this->finding($tainted ? Severity::High : Severity::Medium, "Unsanitized dynamic value written to DOM sink {$sink}: if any part is attacker-controlled, arbitrary JavaScript runs in the browser.", 'Use textContent / innerText (or JSX/template text binding), or sanitize HTML first with DOMPurify.sanitize().', $file, $line, $raw);
    }

    private function isStaticLiteral(string $expr): bool
    {
        return preg_match('/^(?:\'[^\']*\'|"[^"]*"|`[^$`]*`|\d+(?:\.\d+)?|true|false|null)$/', $expr) === 1;
    }
}
