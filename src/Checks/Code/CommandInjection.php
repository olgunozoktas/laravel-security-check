<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Shell command execution built from variables without escapeshellarg() or argument arrays (OS command injection). */
final class CommandInjection extends BaseFileCheck
{
    private const SHELL_FN = '/(?<![\w>:$])(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(([^;]+)/';

    private const PROCESS_SHELL = '/\bProcess::(?:run|start|fromShellCommandline)\s*\(\s*(?!\[)([^;]+)/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, '`') && preg_match('/\b(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec|Process)\b/', $rawText) !== 1) {
            return [];
        }
        $raw = $context->files->lines($file);
        $backtickLines = str_contains($rawText, '`') ? array_flip($this->backtickLinesWithVariables($rawText)) : [];
        $taint = $context->files->phpTaint($file);
        $out = [];

        $phpLines = $context->files->phpLines($file);
        foreach ($phpLines as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;

            if (isset($backtickLines[$ln])) {
                $out[] = $this->finding(
                    Severity::High,
                    'Shell backtick operator interpolates a PHP variable directly into a shell command.',
                    'Use Illuminate\\Support\\Facades\\Process::run([\'cmd\', $arg]) with an argument array so the shell never interprets metacharacters.',
                    $file,
                    $ln,
                    $code,
                );

                continue;
            }

            if (preg_match('/\bfunction\s+(?:exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(/i', $line) === 1) {
                continue;
            }

            $arg = null;
            if (preg_match(self::SHELL_FN, $line, $m) === 1) {
                $arg = $m[1];
            } elseif (preg_match(self::PROCESS_SHELL, $line, $m) === 1) {
                $arg = $m[1];
            }
            if ($arg === null || preg_match('/\$\w+/', $arg) !== 1 || preg_match('/^\s*\[/', $arg) === 1) {
                continue;
            }
            if (str_contains($arg, 'escapeshellarg(') && preg_match('/"[^"]*\{?\$\w+/', $arg) !== 1) {
                continue;
            }
            // If the command string variable was built via escapeshellarg() right above (e.g. sprintf('git %s', escapeshellarg($dir))), skip.
            if (preg_match('/^\s*(\$[a-zA-Z_]\w*)(?:\s*\.\s*[\'"][^\'"]*[\'"])?\s*(?:,|\))/', $arg, $vm) === 1) {
                $prior = implode("\n", array_slice($phpLines, max(0, $i - 10), min(10, $i)));
                if (str_contains($prior, $vm[1].' =') && str_contains($prior, 'escapeshellarg(')) {
                    continue;
                }
            }

            $live = preg_match('/\$request\b|request\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b/', $arg) === 1
                || TaintTracker::containsAnyVar($arg, $taint[$i] ?? []);
            $out[] = $this->finding(
                $live ? Severity::High : Severity::Medium,
                $live ? 'A shell command is built from request data: an attacker can inject shell metacharacters and run arbitrary commands.'
                    : 'A shell command is built from a PHP variable without escapeshellarg() or an argument array.',
                'Pass arguments as an array to Process::run([\'binary\', $arg]) (never a concatenated shell string), or wrap every argument in escapeshellarg().',
                $file,
                $ln,
                $code,
            );
        }

        return $out;
    }

    /** @return list<int> 1-based line numbers of real PHP backtick shell expressions containing a variable */
    private function backtickLinesWithVariables(string $source): array
    {
        if (! str_contains($source, '<?')) {
            return [];
        }
        $lines = [];
        $inBacktick = false;
        $startLine = 0;
        $hasVar = false;
        $currentLine = 1;

        foreach (@token_get_all($source) as $token) {
            if (is_array($token)) {
                [$id, $text, $ln] = $token;
                $currentLine = $ln + substr_count($text, "\n");
                if ($inBacktick && $id === T_VARIABLE) {
                    $hasVar = true;
                }

                continue;
            }
            if ($token === '`') {
                if (! $inBacktick) {
                    $inBacktick = true;
                    $startLine = $currentLine;
                    $hasVar = false;
                } else {
                    if ($hasVar) {
                        $lines[] = $startLine;
                    }
                    $inBacktick = false;
                }
            }
        }

        return array_values(array_unique($lines));
    }
}
