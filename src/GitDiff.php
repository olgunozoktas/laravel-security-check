<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/** Resolves changed or staged file paths relative to a repository root for `--diff` and `--staged` scans. */
final class GitDiff
{
    /**
     * @return list<string>|null relative paths (empty list = no changed files; null = git unavailable or bad ref)
     */
    public static function changedFiles(string $base, ?string $ref = null, bool $staged = false): ?array
    {
        if (! is_dir($base.'/.git') && ! is_file($base.'/.git')) {
            return null;
        }

        if ($staged) {
            $cmd = 'git -C '.escapeshellarg($base).' diff --cached --name-only --diff-filter=ACMR 2>/dev/null';
        } elseif ($ref !== null && $ref !== '') {
            // escapeshellarg() stops the shell, not git: "--output=<file>" would be read as an option and write a file.
            if (str_starts_with($ref, '-')) {
                return null;
            }
            $cmd = 'git -C '.escapeshellarg($base).' diff --name-only --diff-filter=ACMR '.escapeshellarg($ref).' 2>/dev/null';
        } else {
            return null;
        }

        $out = [];
        $code = 0;
        @exec($cmd, $out, $code);
        if ($code !== 0) {
            return null;
        }

        $files = [];
        foreach ($out as $line) {
            $rel = ltrim(str_replace('\\', '/', trim($line)), '/');
            if ($rel !== '' && is_file($base.'/'.$rel)) {
                $files[] = $rel;
            }
        }
        sort($files);

        return array_values(array_unique($files));
    }
}
