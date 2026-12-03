<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Frontend;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Dynamic JavaScript code execution: eval(), new Function(), string-argument setTimeout()/setInterval() and tainted dynamic import(). */
final class JsDynamicCodeExecution extends FrontendCheck implements FileCheck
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
        if (preg_match('/\b(?:eval|Function|setTimeout|setInterval|import)\s*\(/', $context->files->text($file)) !== 1) {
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
        if (preg_match('/(?<![.\w$])eval\s*\(\s*([^)]+)\)/', $masked) === 1) {
            $out[] = $this->finding(Severity::High, 'eval() compiles and runs arbitrary JavaScript strings, breaking Content Security Policy and turning data into XSS.', 'Use JSON.parse() for JSON data or explicit functions/dispatch maps instead of eval().', $file, $line, $raw);

            return;
        }
        if (preg_match('/\bnew\s+Function\s*\(/', $masked) === 1) {
            $out[] = $this->finding(Severity::High, 'new Function() compiles string arguments as executable JavaScript (equivalent to eval).', 'Replace new Function() with normal functions or a safe expression evaluator.', $file, $line, $raw);

            return;
        }
        if (preg_match('/(?<![.\w$])(?:setTimeout|setInterval)\s*\(\s*(?:\'[^\']*\'|"[^"]*"|`[^`]*`)/', $masked) === 1) {
            $hasInterp = preg_match('/`[^`]*\$\{|\+\s*\w+/', $masked) === 1;
            $out[] = $this->finding($hasInterp ? Severity::High : Severity::Medium, 'setTimeout()/setInterval() called with a string argument evaluates that string like eval().', 'Pass a function callback: setTimeout(() => doWork(), 500).', $file, $line, $raw);

            return;
        }
        if (preg_match('/(?<![.\w$])import\s*\([^\n;]*(?:location\.|searchParams|URLSearchParams|window\.name|document\.referrer)/', $masked) === 1) {
            $out[] = $this->finding(Severity::High, 'Dynamic import() takes a module specifier derived from URL/browser input, allowing arbitrary script loading.', 'Map allowed module keys via a static switch/object of literal import() calls.', $file, $line, $raw);
        }
    }
}
