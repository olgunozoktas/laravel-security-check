<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Debug functions (phpinfo, dd, dump, var_dump, ray) left in application code or Blade views. */
final class DebugLeftovers extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return [...$context->files->list(['app', 'routes'], ['.php']), ...$context->bladeFiles()];
    }

    public function checkFile(string $file, Context $context): array
    {
        $rawText = $context->files->text($file);
        if (str_ends_with($file, '.blade.php')) {
            if (! str_contains($rawText, '@dd') && ! str_contains($rawText, '@dump')) {
                return [];
            }
            $out = [];
            foreach ($context->files->grepBlade([$file], '/@(?:dd|dump)\s*\(/') as [, $line, $code]) {
                $out[] = $this->finding(Severity::Medium, 'Blade @dd/@dump directive left in a view: it dumps live application data into rendered HTML.', 'Remove @dd/@dump from the Blade template.', $file, $line, $code);
            }

            return $out;
        }

        if (preg_match('/\b(?:phpinfo|xdebug_info|dd|dump|ddd|var_dump|ray)\s*\(/', $rawText) !== 1) {
            return [];
        }
        $masked = $context->files->phpCodeLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;
            // A definition (`public function dump()` of a DTO or a collection class) is not a call.
            $line = (string) preg_replace('/\bfunction\s+&?\w+/', 'function _', $line);
            if (preg_match('/(?<![\w>:$])(?:phpinfo|xdebug_info)\s*\(/', $line) === 1) {
                $out[] = $this->finding(Severity::High, 'phpinfo()/xdebug_info() exposes full PHP configuration, environment variables and server internals.', 'Remove phpinfo()/xdebug_info() from application code.', $file, $ln, $code);
            } elseif (preg_match('/(?<![\w>:$])(?:dd|dump|ddd|var_dump|ray)\s*\(/', $line) === 1) {
                $out[] = $this->finding(Severity::Medium, 'Debug output helper left in application code: it can dump models, sessions or secrets into HTTP responses.', 'Remove dd()/dump()/var_dump()/ray() before shipping.', $file, $ln, $code);
            }
        }

        return $out;
    }
}
