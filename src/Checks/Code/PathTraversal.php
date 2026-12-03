<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** File read, write, delete or download paths from request input (direct or 1-hop tainted variable) without basename()/realpath(). */
final class PathTraversal extends BaseFileCheck
{
    private const REQ = '(?:\$request->|\brequest\s*\(|\$_(?:GET|POST|REQUEST)\b)';

    /** The uploaded file object or its temporary path; not followed by a client-supplied name or type. */
    private const UPLOAD = '/(?:\$request->|\brequest\s*\(\s*\)->)(?:file|allFiles|hasFile)\s*\([^)]*\)(?!\s*(?:\[[^\]]*\]\s*)*\??->\s*(?:getClient\w*|clientExtension)\b)/';

    private const SINK_CALL = '/(?:(?<![\w>:$])(?:file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|is_file)|(?:Storage|File)::(?:get|put|delete|download|path|response|exists)|response\s*\(\s*\)->(?:download|file))\s*\(([^;\n]+)/';

    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|copy|rename|is_file|Storage|File|download)\b/', $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($masked as $i => $line) {
            if (preg_match(self::SINK_CALL, $line, $m) !== 1) {
                continue;
            }
            $args = $m[1];
            if (preg_match('/\b(?:basename|realpath)\s*\(/', $line) === 1) {
                continue;
            }
            // An uploaded file's own path (`$request->file('f')->getRealPath()`) is the server's temporary file, not input.
            $direct = preg_match('/'.self::REQ.'/', (string) preg_replace(self::UPLOAD, '', $args)) === 1;
            $tainted = TaintTracker::containsAnyVar($args, $taint[$i] ?? []);
            if (! $direct && ! $tainted) {
                continue;
            }
            $out[] = $this->finding(
                Severity::High,
                'A filesystem or Storage operation takes a path derived from request input: "../" sequences can read or overwrite arbitrary files.',
                'Strip directory segments with basename() or resolve records by ID from the database; verify realpath($full) stays inside the intended base directory.',
                $file,
                $i + 1,
                $raw[$i] ?? $line,
            );
        }

        return $out;
    }
}
