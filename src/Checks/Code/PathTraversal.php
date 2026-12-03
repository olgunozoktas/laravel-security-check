<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** File read, write, delete or download paths taken directly from request input without basename()/realpath() containment (path traversal). */
final class PathTraversal extends BaseCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    private const SINK = '/(?:(?<![\w>:$])(?:file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|is_file)|(?:Storage|File)::(?:get|put|delete|download|path|response|exists)|->(?:download|file))\s*\([^;\n]*'.self::REQ.'/';

    public function group(): string { return 'code'; }

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|is_file|Storage|File|download)\b/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                if (preg_match(self::SINK, $line) !== 1) {
                    continue;
                }
                // Skip `$request->file('avatar')` (UploadedFile accessor, not a file path sink).
                if (preg_match('/\$request->file\s*\(/', $line) === 1 && preg_match('/(?:file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|Storage::|File::|response\(\)->)/', $line) !== 1) {
                    continue;
                }
                if (preg_match('/\b(?:basename|realpath)\s*\(/', $line) === 1) {
                    continue;
                }
                $out[] = $this->finding(
                    Severity::High,
                    'A filesystem or Storage operation takes a path directly from request input: "../" sequences can read or overwrite arbitrary files.',
                    'Strip directory segments with basename() or resolve records by ID from the database; verify realpath($full) stays inside the intended base directory.',
                    $file,
                    $i + 1,
                    $raw[$i] ?? $line,
                );
            }
        }

        return $out;
    }
}
