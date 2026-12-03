<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Database backup configs targeting a public disk or omitting archive encryption expose full SQL dumps. */
final class BackupStorageSecurity extends DatabaseCheck
{
    public function applies(Context $context): bool
    {
        return $context->files->exists('config/backup.php') || is_array($context->config('backup'));
    }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['config/backup.php', 'config/filesystems.php']);
    }

    public function run(Context $context): array
    {
        $backup = $context->config('backup');
        if (! is_array($backup)) {
            return [];
        }
        $out = [];

        $disks = (array) ($backup['backup']['destination']['disks'] ?? $backup['destination']['disks'] ?? []);
        foreach ($disks as $disk) {
            $diskName = (string) $disk;
            $diskCfg = $context->config("filesystems.disks.{$diskName}");
            $visibility = is_array($diskCfg) ? (string) ($diskCfg['visibility'] ?? '') : '';
            $root = is_array($diskCfg) ? (string) ($diskCfg['root'] ?? '') : '';

            if ($diskName === 'public' || $visibility === 'public' || str_contains($root, 'public/')) {
                $out[] = $this->finding(
                    Severity::High,
                    "Backup destination disk \"{$diskName}\" is publicly accessible: full database SQL dumps can be downloaded by anyone.",
                    'Store backups on a private, non-public disk (such as a private S3 bucket or private local directory outside public/).',
                    'config/backup.php',
                );
            }
        }

        $password = $backup['backup']['password'] ?? null;
        $encryption = $backup['backup']['encryption'] ?? null;
        if (($context->production() || $context->strict) && ($password === null || $password === '' || $encryption === false)) {
            $out[] = $this->finding(
                Severity::Medium,
                'Database backups have no archive encryption password configured in config/backup.php.',
                'Set backup.backup.password from a secret environment variable and keep backup.backup.encryption enabled (default ZipArchive::EM_AES_256).',
                'config/backup.php',
            );
        }

        return $out;
    }
}
