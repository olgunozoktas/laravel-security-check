<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** PHP unserialize() without allowed_classes => false (or an explicit class list) or phar:// stream wrappers can instantiate POP gadget chains (RCE). */
final class UnsafeDeserialization extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/unserialize\s*\(|phar:\/\//', $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $code = $raw[$i] ?? $line;
            if (preg_match_all('/(?<![\w>:$])unserialize\s*\(/', $line, $all, PREG_OFFSET_CAPTURE) > 0) {
                foreach ($all[0] as [, $offset]) {
                    // The options array often stands on the next lines: read the statement up to its `;`, and no further.
                    $statement = substr($line, $offset);
                    for ($k = $i + 1; ! str_contains($statement, ';') && $k < min(count($masked), $i + 10); $k++) {
                        $statement .= "\n".$masked[$k];
                    }
                    $end = strpos($statement, ';');
                    if ($end !== false) {
                        $statement = substr($statement, 0, $end);
                    }
                    if (preg_match('/[\'"]allowed_classes[\'"]\s*=>\s*(?:false\b|\[|array\s*\()/i', $statement) !== 1) {
                        $out[] = $this->finding(Severity::High, 'unserialize() without [\'allowed_classes\' => false] can instantiate arbitrary PHP classes and execute POP gadget chains.', 'Use json_decode() for structured data, or pass [\'allowed_classes\' => false] to unserialize() and never unserialize untrusted input.', $file, $ln, $code);
                        break; // One finding per line.
                    }
                }
            }
            if (preg_match('/phar:\/\/.*(?:\$\w+|\.\s*\$)/', $line) === 1) {
                $out[] = $this->finding(Severity::High, 'phar:// stream wrapper with a dynamic path triggers automatic PHP metadata deserialization.', 'Never build phar:// paths from user-controlled values; validate paths and disallow phar:// schemes.', $file, $ln, $code);
            }
        }

        return $out;
    }
}
