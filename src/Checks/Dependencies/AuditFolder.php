<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Dependencies;

/**
 * A new, empty folder for one JavaScript audit, outside the scanned repository. The scanned repository is not
 * trusted: its `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.yarn/`, `.pnpmfile.cjs`, `bunfig.toml` and `.corepack.env` can
 * start its own code (a Yarn release or plugin, a pnpmfile) or send the audit and the user's registry token to another
 * registry. The folder holds only the lockfile and a package.json with the dependency fields, so no repository setting
 * reaches the package manager.
 *
 * Yarn and pnpm also read settings from the parent folders of the audit folder. So the folder is made only below a
 * parent where no other user can write a file: the user's cache folder (`$XDG_CACHE_HOME`, else `~/.cache`), else
 * the system temp folder when it is private to the user (macOS). A shared `/tmp` is never used.
 */
final class AuditFolder
{
    /** The package.json fields that an audit reads; `scripts`, `workspaces` and settings are left out. */
    private const MANIFEST_FIELDS = [
        'name', 'version', 'private', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies',
        'overrides', 'resolutions', 'packageManager',
    ];

    /** The largest lockfile that is copied: a larger file is not a lockfile that a package manager wrote. */
    public const MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;

    private const PREFIX = 'laravel-security-check-audit-';

    /** Why the lockfile is not copied (a link, not a regular file, too large), or null when it can be copied. */
    public static function lockfileProblem(string $path): ?string
    {
        if (is_link($path)) {
            return 'the lockfile is a symbolic link';
        }
        if (! is_file($path)) {
            return 'the lockfile is not a regular file';
        }
        if ((int) filesize($path) > self::MAX_LOCKFILE_BYTES) {
            return 'the lockfile is larger than '.(self::MAX_LOCKFILE_BYTES / 1024 / 1024).' MB';
        }

        return null;
    }

    /**
     * The folder with the lockfile and the reduced package.json, or null when it cannot be made safely.
     *
     * @param  list<string>|null  $parents  the parent folders to try, in order; null: the cache folder, then the temp folder
     */
    public static function create(string $base, string $lockfile, array $manifest, ?array $parents = null): ?string
    {
        $dir = self::makeFolder($parents ?? self::defaultParents());
        if ($dir === null) {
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
        if (@file_put_contents("$dir/package.json", (string) $json) === false || ! self::copyLockfile("$base/$lockfile", "$dir/$lockfile")) {
            self::remove($dir);

            return null;
        }

        return $dir;
    }

    /** Removes the folder and each file in it (a package manager may add a cache or state file). */
    public static function remove(string $dir): void
    {
        if (! str_starts_with(basename($dir), self::PREFIX) || ! is_dir($dir) || is_link($dir)) {
            return;
        }
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $item->isDir() && ! $item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($dir);
    }

    /** @return list<string> */
    private static function defaultParents(): array
    {
        $parents = [];
        $cache = (string) getenv('XDG_CACHE_HOME');
        $home = (string) getenv('HOME');
        if ($cache !== '' && str_starts_with($cache, '/')) {
            $parents[] = rtrim($cache, '/').'/laravel-security-check';
        } elseif ($home !== '' && str_starts_with($home, '/')) {
            $parents[] = rtrim($home, '/').'/.cache/laravel-security-check';
        }
        $parents[] = sys_get_temp_dir();

        return $parents;
    }

    /** A new folder with a random name in the first parent that only the user and root can write to, and above it. */
    private static function makeFolder(array $parents): ?string
    {
        $me = function_exists('posix_geteuid') ? posix_geteuid() : null;
        foreach ($parents as $parent) {
            if (! is_dir($parent)) {
                @mkdir($parent, 0700, true);
            }
            $real = realpath($parent);
            if ($real === false || ! is_dir($real)) {
                continue;
            }
            $dir = rtrim($real, '/').'/'.self::PREFIX.bin2hex(random_bytes(8));
            // mkdir fails when the name exists, so this process made the folder and owns it.
            if (! @mkdir($dir, 0700)) {
                continue;
            }
            if (self::onlyOwnerWrites($dir, $me ?? (int) fileowner($dir))) {
                return $dir;
            }
            @rmdir($dir);
        }

        return null;
    }

    /** True when the folder and each folder above it is owned by the user or root and no group or other user can write it. */
    private static function onlyOwnerWrites(string $dir, int $me): bool
    {
        for ($path = $dir; ; $path = dirname($path)) {
            $stat = @lstat($path);
            if ($stat === false || ($stat['mode'] & 0170000) !== 0040000 || ! in_array($stat['uid'], [0, $me], true) || ($stat['mode'] & 0022) !== 0) {
                return false;
            }
            if ($path === dirname($path)) {
                return true;
            }
        }
    }

    /** Copies at most MAX_LOCKFILE_BYTES of a regular file; false when the file changed to another file after the check. */
    private static function copyLockfile(string $from, string $to): bool
    {
        if (self::lockfileProblem($from) !== null) {
            return false;
        }
        $link = @lstat($from);
        $in = @fopen($from, 'rb');
        if ($in === false || $link === false) {
            return false;
        }
        $opened = fstat($in);
        $out = @fopen($to, 'xb');
        $copied = false;
        if ($out !== false && $opened !== false && $opened['ino'] === $link['ino'] && $opened['dev'] === $link['dev']) {
            $bytes = stream_copy_to_stream($in, $out, self::MAX_LOCKFILE_BYTES + 1);
            $copied = $bytes !== false && $bytes <= self::MAX_LOCKFILE_BYTES;
        }
        fclose($in);
        if ($out !== false) {
            fclose($out);
        }

        return $copied;
    }
}
