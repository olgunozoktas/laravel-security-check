<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

/**
 * A new, empty folder for one JavaScript audit, outside the scanned repository. The scanned repository is not
 * trusted: its `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.yarn/`, `.pnpmfile.cjs`, `bunfig.toml` and `.corepack.env` can
 * start its own code (a Yarn release or plugin, a pnpmfile) or send the audit and the user's registry token to another
 * registry. The folder holds only the lockfile and a package.json with the dependency fields, so no repository setting
 * reaches the package manager.
 */
final class AuditFolder
{
    /** The package.json fields that an audit reads; `scripts`, `workspaces` and settings are left out. */
    private const MANIFEST_FIELDS = [
        'name', 'version', 'private', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies',
        'overrides', 'resolutions', 'packageManager',
    ];

    /** The folder with the lockfile and the reduced package.json, or null when it cannot be made. */
    public static function create(string $base, string $lockfile, array $manifest): ?string
    {
        $dir = rtrim(sys_get_temp_dir(), '/').'/laravel-security-check-audit-'.bin2hex(random_bytes(8));
        if (! @mkdir($dir, 0700)) {
            return null;
        }
        $reduced = array_intersect_key($manifest, array_flip(self::MANIFEST_FIELDS));
        if (is_array($manifest['pnpm'] ?? null)) {
            $pnpm = array_intersect_key($manifest['pnpm'], array_flip(['overrides', 'auditConfig']));
            if ($pnpm !== []) {
                $reduced['pnpm'] = $pnpm;
            }
        }
        $json = json_encode($reduced === [] ? new \stdClass : $reduced, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (@file_put_contents("$dir/package.json", (string) $json) === false || ! @copy("$base/$lockfile", "$dir/$lockfile")) {
            self::remove($dir);

            return null;
        }

        return $dir;
    }

    /** Removes the folder and each file in it (a package manager may add a cache or state file). */
    public static function remove(string $dir): void
    {
        if (! str_contains(basename($dir), 'laravel-security-check-audit-') || ! is_dir($dir)) {
            return;
        }
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $item->isDir() && ! $item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($dir);
    }
}
