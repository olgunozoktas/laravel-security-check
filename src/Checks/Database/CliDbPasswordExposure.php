<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Passing database passwords on mysqldump/mysql/pg_dump/psql command lines exposes credentials in the OS process list (ps aux). */
final class CliDbPasswordExposure extends DatabaseCheck implements FileCheck
{
    private const MYSQL_PATTERN = '/\b(?:mysqldump|mysql|mariadb-dump|mariadb)\b[^\n;]*(?:\s-p(?:\S|\$)|\s--password\s*=(?!>))/i';

    private const PG_PATTERN = '/\bPGPASSWORD\s*=(?!>)\s*\S[^\n;]*\b(?:pg_dump|psql)\b|\b(?:pg_dump|psql)\b[^\n;]*\bPGPASSWORD\s*=(?!>)/i';

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes', 'config'], ['.php']);
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        if (preg_match('/mysqldump|mysql|pg_dump|psql|mariadb-dump|mariadb/i', $context->files->text($file)) !== 1) {
            return [];
        }
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($context->files->phpLines($file) as $i => $maskedLine) {
            if (trim($maskedLine) === '') {
                continue;
            }
            $rawLine = $rawLines[$i] ?? '';
            if (preg_match(self::MYSQL_PATTERN, $rawLine) === 1 || preg_match(self::PG_PATTERN, $rawLine) === 1) {
                $out[] = $this->finding(
                    Severity::High,
                    'A database CLI command passes a password on the command line (-p/--password/PGPASSWORD=): any local process can read credentials from ps aux / /proc.',
                    'Pass credentials via Process::env([\'MYSQL_PWD\' => $pw]) / Process::env([\'PGPASSWORD\' => $pw]) or a mode-0600 defaults/pgpass file instead of CLI arguments.',
                    $file,
                    $i + 1,
                    $rawLine,
                );
            }
        }

        return $out;
    }
}
