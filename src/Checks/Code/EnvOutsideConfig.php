<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** env() outside config/: after php artisan config:cache it answers null, so a secret check or a feature switch goes quiet. */
final class EnvOutsideConfig extends BaseCheck
{
    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes', 'resources/views'], ['.php']);
        foreach ($files as $file) {
            if (! str_contains($context->files->text($file), 'env(')) {
                continue;
            }
            if (str_ends_with($file, '.blade.php')) {
                $maskedLines = explode("\n", \Olgun\SecurityCheck\SourceMasker::stripPhpCommentsAndStrings($context->files->bladeText($file)));
            } else {
                $maskedLines = $context->files->phpCodeLines($file);
            }
            $rawLines = $context->files->lines($file);
            foreach ($maskedLines as $i => $masked) {
                if (preg_match('/(?<![\w>:$])env\(\s*[\'"]/', $masked) === 1) {
                    $out[] = $this->finding(Severity::Low, 'env() outside config/: after php artisan config:cache it returns null.',
                        'Read it in a config file (\'key\' => env(\'X\')) and use config(\'file.key\') in the code.', $file, $i + 1, $rawLines[$i] ?? $masked);
                }
            }
        }

        return $out;
    }
}
