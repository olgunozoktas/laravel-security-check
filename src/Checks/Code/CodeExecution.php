<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** Dynamic PHP code execution sinks: eval(), create_function(), preg_replace /e, tainted include/require, call_user_func and Blade::render. */
final class CodeExecution extends BaseFileCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b)';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/\b(?:eval|create_function|preg_replace|include|include_once|require|require_once|call_user_func|call_user_func_array|Blade)\b/i', $context->files->text($file)) !== 1) {
            return [];
        }
        $codeLines = $context->files->phpCodeLines($file);
        $phpLines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($codeLines as $i => $codeLine) {
            $ln = $i + 1;
            $phpLine = $phpLines[$i] ?? $codeLine;
            $raw = $rawLines[$i] ?? $codeLine;
            $active = $taint[$i] ?? [];

            if (preg_match('/(?<![\w>:$])eval\s*\(/', $codeLine) === 1) {
                $out[] = $this->finding(Severity::High, 'eval() executes arbitrary PHP strings as code.', 'Remove eval() and replace it with explicit PHP logic or a safe parser/expression allow-list.', $file, $ln, $raw);
            }
            if (preg_match('/(?<![\w>:$])create_function\s*\(/', $codeLine) === 1) {
                $out[] = $this->finding(Severity::High, 'create_function() dynamically compiles PHP strings via eval (removed in PHP 8).', 'Replace create_function() with an anonymous closure (fn () => ...).', $file, $ln, $raw);
            }
            if (preg_match('/(?<![\w>:$])preg_replace\s*\(\s*[\'"]([^\'"]+)\/[a-zA-Z]*e[a-zA-Z]*[\'"]/', $phpLine) === 1) {
                $out[] = $this->finding(Severity::High, 'preg_replace() with the /e modifier executes replacement strings as PHP code.', 'Use preg_replace_callback() with a closure instead.', $file, $ln, $raw);
            }
            if (preg_match('/\b(?:include|include_once|require|require_once)\b([^;\n]+)/', $codeLine, $im) === 1
                && (preg_match('/'.self::REQ.'/', $im[1]) === 1 || TaintTracker::containsAnyVar($im[1], $active))) {
                $out[] = $this->finding(Severity::High, 'Dynamic include/require receives request data: local or remote file inclusion leads to arbitrary code execution.', 'Map user input through a static allow-list of known files or views.', $file, $ln, $raw);
            }
            if (preg_match('/(?<![\w>:$])call_user_func(?:_array)?\s*\(\s*([^,;\)]+)/', $codeLine, $cm) === 1
                && (preg_match('/'.self::REQ.'/', $cm[1]) === 1 || TaintTracker::containsAnyVar($cm[1], $active))) {
                $out[] = $this->finding(Severity::High, 'call_user_func() invokes a callable derived from request input.', 'Dispatch via a match() / allow-list map of permitted handler callables.', $file, $ln, $raw);
            }
            if (preg_match('/Blade::(?:render|compileString)\s*\(\s*([^,;\)]+)/', $codeLine, $bm) === 1
                && (preg_match('/'.self::REQ.'/', $bm[1]) === 1 || TaintTracker::containsAnyVar($bm[1], $active))) {
                $out[] = $this->finding(Severity::High, 'Blade::render()/compileString() compiles user-controlled template text: Server-Side Template Injection gives full PHP execution.', 'Never compile user-supplied Blade strings; pass user values as template data variables or use a sandboxed template engine.', $file, $ln, $raw);
            }
        }

        return $out;
    }
}
