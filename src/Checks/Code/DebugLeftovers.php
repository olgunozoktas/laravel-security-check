<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Debug functions (phpinfo, dd, dump, var_dump, ray) left in application code or Blade views. */
final class DebugLeftovers extends BaseCheck
{
    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $phpFiles = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($phpFiles as $file) {
            if (preg_match('/\b(?:phpinfo|xdebug_info|dd|dump|ddd|var_dump|ray)\s*\(/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpCodeLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match('/(?<![\w>:$])(?:phpinfo|xdebug_info)\s*\(/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'phpinfo()/xdebug_info() exposes full PHP configuration, environment variables and server internals.',
                        'Remove phpinfo()/xdebug_info() from application code.',
                        $file,
                        $ln,
                        $code,
                    );
                } elseif (preg_match('/(?<![\w>:$])(?:dd|dump|ddd|var_dump|ray)\s*\(/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        'Debug output helper left in application code: it can dump models, sessions or secrets into HTTP responses.',
                        'Remove dd()/dump()/var_dump()/ray() before shipping.',
                        $file,
                        $ln,
                        $code,
                    );
                }
            }
        }

        foreach ($context->files->grepBlade($context->bladeFiles(), '/@(?:dd|dump)\s*\(/') as [$file, $line, $code]) {
            $out[] = $this->finding(
                Severity::Medium,
                'Blade @dd/@dump directive left in a view: it dumps live application data into rendered HTML.',
                'Remove @dd/@dump from the Blade template.',
                $file,
                $line,
                $code,
            );
        }

        return $out;
    }
}
