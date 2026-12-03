<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

use FilesystemIterator;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Routing\Router;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/** What a check may read: the app's base path, environment, config, routes, strict/offline flags and source files. */
final class Context
{
    public readonly SourceFiles $files;

    /** @var array<string, mixed>|null */
    private ?array $composerData = null;

    /** @var array<string, mixed>|null */
    private ?array $packageData = null;

    /**
     * @param  list<string>|null  $onlyFiles  Optional file allow-list for `--diff` / `--staged` scans
     */
    public function __construct(
        public readonly Application $app,
        public readonly bool $offline = false,
        public readonly bool $strict = false,
        public readonly ?array $onlyFiles = null,
        private readonly ?string $todayOverride = null,
    ) {
        $this->files = new SourceFiles(rtrim($app->basePath(), '/'), $onlyFiles);
    }

    public function base(): string
    {
        return rtrim($this->app->basePath(), '/');
    }

    public function today(): string
    {
        return $this->todayOverride ?? gmdate('Y-m-d');
    }

    public function environment(): string
    {
        return (string) $this->app->environment();
    }

    public function production(): bool
    {
        return $this->app->environment('production');
    }

    public function config(string $key, mixed $default = null): mixed
    {
        return $this->app['config']->get($key, $default);
    }

    public function router(): Router
    {
        return $this->app['router'];
    }

    /** @return array<string, mixed> */
    public function composerJson(): array
    {
        if ($this->composerData !== null) {
            return $this->composerData;
        }
        $decoded = json_decode((string) @file_get_contents($this->base().'/composer.json'), true);

        return $this->composerData = is_array($decoded) ? $decoded : [];
    }

    /** @return array<string, mixed> */
    public function packageJson(): array
    {
        if ($this->packageData !== null) {
            return $this->packageData;
        }
        $decoded = json_decode((string) @file_get_contents($this->base().'/package.json'), true);

        return $this->packageData = is_array($decoded) ? $decoded : [];
    }

    /** The packages that composer.json requires for every environment (not require-dev). @return list<string> */
    public function requiredPackages(): array
    {
        $require = $this->composerJson()['require'] ?? null;

        return array_keys(is_array($require) ? $require : []);
    }

    public function hasLivewire(): bool
    {
        return class_exists(\Livewire\Component::class)
            || $this->files->exists('vendor/livewire/livewire')
            || in_array('livewire/livewire', $this->requiredPackages(), true);
    }

    public function hasInertia(): bool
    {
        if (in_array('inertiajs/inertia-laravel', $this->requiredPackages(), true)
            || $this->files->exists('app/Http/Middleware/HandleInertiaRequests.php')
            || $this->files->exists('vendor/inertiajs/inertia-laravel')) {
            return true;
        }
        $pkg = $this->packageJson();
        $deps = [...array_keys((array) ($pkg['dependencies'] ?? [])), ...array_keys((array) ($pkg['devDependencies'] ?? []))];
        foreach ($deps as $dep) {
            if (str_starts_with((string) $dep, '@inertiajs/')) {
                return true;
            }
        }

        return false;
    }

    public function hasFrontend(): bool
    {
        return $this->frontendFiles() !== [] || $this->files->exists('package.json');
    }

    /** PHP files of the app's own code. @return list<string> */
    public function phpFiles(): array
    {
        return $this->files->list(['app', 'routes', 'config', 'database', 'bootstrap'], ['.php']);
    }

    /** @return list<string> */
    public function bladeFiles(): array
    {
        return $this->files->list(['resources/views'], ['.blade.php']);
    }

    /**
     * JS, TS, React (JSX/TSX), Vue and Svelte files under configured frontend paths.
     *
     * @return list<string>
     */
    public function frontendFiles(): array
    {
        $paths = array_values(array_filter(array_map('strval', (array) $this->config(
            'security-check.frontend_paths',
            ['resources/js', 'resources/ts', 'resources/src', 'resources/components', 'resources/views'],
        ))));

        return $this->files->list($paths, ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte'], true);
    }

    /** @return list<string> */
    public function reactFiles(): array
    {
        return array_values(array_filter(
            $this->frontendFiles(),
            static fn (string $f): bool => preg_match('/\.(?:jsx|tsx|js|ts|mjs|cjs)$/i', $f) === 1,
        ));
    }

    /** @return list<string> */
    public function vueSvelteFiles(): array
    {
        return array_values(array_filter(
            $this->frontendFiles(),
            static fn (string $f): bool => str_ends_with($f, '.vue') || str_ends_with($f, '.svelte'),
        ));
    }

    /**
     * Stable fingerprint of config, strict mode and the code of every check for ResultCache invalidation. The code
     * part makes a package upgrade, or an edit of an app's own check, drop the findings that the old code cached.
     */
    public function cacheFingerprint(): string
    {
        return hash('sha256', (string) json_encode([
            'strict' => $this->strict,
            'config' => $this->config('security-check', []),
            'code' => self::codeFingerprint(__DIR__),
            'own_checks' => self::codeFingerprint($this->base().'/'.(string) $this->config('security-check.checks_path', 'app/SecurityChecks')),
        ]));
    }

    /** SHA-1 over the relative path and content of each PHP file under `$dir`; '' when the folder does not exist. */
    public static function codeFingerprint(string $dir): string
    {
        if (! is_dir($dir)) {
            return '';
        }
        $parts = [];
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
        foreach ($iterator as $file) {
            if ($file instanceof SplFileInfo && $file->isFile() && str_ends_with($file->getFilename(), '.php')) {
                $parts[substr($file->getPathname(), strlen($dir))] = (string) @sha1_file($file->getPathname());
            }
        }
        ksort($parts);

        return sha1((string) json_encode($parts));
    }
}
