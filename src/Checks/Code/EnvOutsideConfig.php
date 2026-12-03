<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\SourceMasker;

/** env() outside config/: after php artisan config:cache it answers null, so a secret check or a feature switch goes quiet. */
final class EnvOutsideConfig extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes', 'resources/views'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), 'env(')) {
            return [];
        }
        $maskedLines = str_ends_with($file, '.blade.php')
            ? explode("\n", SourceMasker::stripPhpCommentsAndStrings($context->files->bladeText($file)))
            : $context->files->phpCodeLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($maskedLines as $i => $masked) {
            if (preg_match('/(?<![\w>:$@])env\(\s*[\'"]/', $masked) === 1) {
                $out[] = $this->finding(Severity::Low, 'env() outside config/: after php artisan config:cache it returns null.',
                    'Read it in a config file (\'key\' => env(\'X\')) and use config(\'file.key\') in the code.', $file, $i + 1, $rawLines[$i] ?? $masked);
            }
        }

        return $out;
    }
}
