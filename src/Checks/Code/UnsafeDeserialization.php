<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** PHP unserialize() without allowed_classes => false or phar:// stream wrappers can instantiate POP gadget chains (RCE). */
final class UnsafeDeserialization extends BaseCheck
{
    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/unserialize\s*\(|phar:\/\//', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                $code = $raw[$i] ?? $line;

                if (preg_match('/(?<![\w>:$])unserialize\s*\(([^;]+)/', $line, $m) === 1) {
                    $args = $m[1];
                    if (preg_match('/[\'"]allowed_classes[\'"]\s*=>\s*false\b/i', $args) !== 1) {
                        $out[] = $this->finding(
                            Severity::High,
                            'unserialize() without [\'allowed_classes\' => false] can instantiate arbitrary PHP classes and execute POP gadget chains.',
                            'Use json_decode() for structured data, or pass [\'allowed_classes\' => false] to unserialize() and never unserialize untrusted input.',
                            $file,
                            $ln,
                            $code,
                        );
                    }
                }

                if (preg_match('/phar:\/\/.*(?:\$\w+|\.\s*\$)/', $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'phar:// stream wrapper with a dynamic path triggers automatic PHP metadata deserialization.',
                        'Never build phar:// paths from user-controlled values; validate paths and disallow phar:// schemes.',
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
