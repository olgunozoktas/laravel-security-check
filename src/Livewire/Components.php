<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Livewire;

use Olgun\SecurityCheck\Context;
use WeakMap;

/**
 * The app's Livewire components, as comment-stripped source: class components (`app/`) and single-file or Volt
 * components (`resources/views`, `new class extends Component`). Results are memoized per Context via WeakMap so
 * multiple Livewire checks never re-scan the project tree.
 */
final class Components
{
    public const GUARD = '/\$this->authorize|Gate::|->can\(|->cannot\(|abort_unless|abort_if|::assert\(|policy\(|\$this->ensure\w*\(|\$this->guard\w*\(|::authorize\(|#\[Authorize/';

    public const PERSIST = '/->(?:delete|forceDelete|save|update|create|insert|upsert|increment|decrement|attach|detach|sync|associate|dissociate|restore|push)\s*\(|::(?:create|destroy|insert|upsert|updateOrCreate|firstOrCreate)\s*\(|DB::|->refund\(|->charge\(/';

    public const VALIDATE = '/->validate\s*\(|->validateOnly\s*\(|Validator::make\s*\(|FormRequest\b/';

    /** @var WeakMap<Context, list<string>>|null */
    private static ?WeakMap $filesCache = null;

    private static ?string $lastCheckFile = null;

    private static bool $lastIsComponent = false;

    /** Fast single-file predicate with single-file hot cache for the Visitor loop. */
    public static function isComponentFile(Context $context, string $file): bool
    {
        $cacheKey = spl_object_id($context).':'.$file;
        if (self::$lastCheckFile === $cacheKey) {
            return self::$lastIsComponent;
        }
        self::$lastCheckFile = $cacheKey;
        if (! str_contains($context->files->text($file), 'Component')) {
            return self::$lastIsComponent = false;
        }
        $text = $context->files->phpText($file);

        return self::$lastIsComponent = (
            preg_match('/\bextends\s+(?:\\\\?Livewire\\\\(?:Volt\\\\)?)?Component\b/', $text) === 1
            || str_contains($text, 'new class extends Component')
        );
    }

    /** @return list<string> the relative paths of the files that hold a component */
    public static function files(Context $context): array
    {
        self::$filesCache ??= new WeakMap();
        if (isset(self::$filesCache[$context])) {
            return self::$filesCache[$context];
        }

        $out = [];
        foreach ($context->files->list(['app', 'resources/views'], ['.php']) as $file) {
            if (self::isComponentFile($context, $file)) {
                $out[] = $file;
            }
        }

        return self::$filesCache[$context] = $out;
    }

    /** Comment-stripped lines of a Livewire component (safe for both class and SFC/Blade files). @return list<string> */
    public static function lines(Context $context, string $file): array
    {
        return $context->files->phpLines($file);
    }

    /**
     * Each public, non-static property declaration of a component file: [line number, type, name, line text, the three lines above].
     *
     * @param  list<string>  $lines
     * @return list<array{0: int, 1: string, 2: string, 3: string, 4: string}>
     */
    public static function publicProperties(array $lines): array
    {
        $out = [];
        foreach ($lines as $i => $line) {
            if (preg_match('/^\s*public\s+(?:readonly\s+)?(\??[\w\\\\|]+)?\s*\$(\w+)/', $line, $m) === 1 && ! str_contains($line, 'function')) {
                $above = ($i > 0 ? $lines[$i - 1] : '')."\n".($i > 1 ? $lines[$i - 2] : '')."\n".($i > 2 ? $lines[$i - 3] : '');
                $out[] = [$i + 1, trim((string) ($m[1] ?? ''), '?'), $m[2], trim($line), $above];
            }
        }

        return $out;
    }

    /** @param list<string> $lines @return array<string, string> each method's name (lower case) and up to 45 lines of its body */
    public static function bodies(array $lines): array
    {
        $bodies = [];
        foreach ($lines as $i => $line) {
            if (preg_match('/^\s*(?:public|protected|private)\s+(?:static\s+)?function\s+(\w+)\s*\(/', $line, $m) === 1) {
                $above = ($i > 0 ? $lines[$i - 1] : '')."\n".($i > 1 ? $lines[$i - 2] : '')."\n";
                $bodies[strtolower($m[1])] = $above.implode("\n", array_slice($lines, $i, 45));
            }
        }

        return $bodies;
    }

    /** Does this body write to the database, itself or through a helper of the same class that it calls? */
    public static function persists(string $body, array $bodies, int $depth = 2): bool
    {
        return self::matchesOrCalls(self::PERSIST, $body, $bodies, $depth);
    }

    /** Is this body authorized, itself or through a helper of the same class that it calls (two levels deep)? */
    public static function guarded(string $body, array $bodies, int $depth = 2): bool
    {
        return self::matchesOrCalls(self::GUARD, $body, $bodies, $depth);
    }

    /** Does this body validate input explicitly (`$this->validate()`, form object `->validate()`, `Validator::make`)? */
    public static function validates(string $body, array $bodies, int $depth = 2): bool
    {
        return self::matchesOrCalls(self::VALIDATE, $body, $bodies, $depth);
    }

    /** @param array<string, string> $bodies */
    private static function matchesOrCalls(string $pattern, string $body, array $bodies, int $depth): bool
    {
        if (preg_match($pattern, $body) === 1) {
            return true;
        }
        if ($depth <= 0 || preg_match_all('/\$this->(\w+)\s*\(/', $body, $calls) === 0) {
            return false;
        }
        foreach (array_unique(array_map('strtolower', $calls[1])) as $name) {
            if (isset($bodies[$name]) && self::matchesOrCalls($pattern, $bodies[$name], $bodies, $depth - 1)) {
                return true;
            }
        }

        return false;
    }
}
