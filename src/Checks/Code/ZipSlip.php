<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** ZipArchive::extractTo() without validating archive entry paths against `..` allows overwriting arbitrary server files (Zip Slip). */
final class ZipSlip extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), 'extractTo')) {
            return [];
        }
        $text = $context->files->phpText($file);
        // If the file inspects entries for `..` / realpath containment, treat as guarded.
        $guarded = preg_match('/getNameIndex|statIndex/', $text) === 1
            && preg_match('/\.\.|realpath\s*\(|str_contains\s*\([^,]+,\s*[\'"]\.\.[\'"]\)/', $text) === 1;
        if ($guarded) {
            return [];
        }

        $rawLines = $context->files->lines($file);
        $out = [];
        foreach ($context->files->phpLines($file) as $i => $line) {
            if (preg_match('/->extractTo\s*\(/', $line) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'ZipArchive::extractTo() extracts archive entries without validating entry names against "../" traversal (Zip Slip).',
                    'Iterate $zip->numFiles / $zip->getNameIndex($i), reject any path containing ".." or starting with "/" (or symlink entries), and verify realpath() stays under the destination folder.',
                    $file,
                    $i + 1,
                    $rawLines[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
