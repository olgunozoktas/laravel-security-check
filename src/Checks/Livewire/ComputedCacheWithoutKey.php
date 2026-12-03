<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Livewire\Components;
use Olgun\SecurityCheck\Severity;

/** #[Computed(cache: true)] with no key: the cache key holds no user, so every user reads the first user's value. */
final class ComputedCacheWithoutKey extends LivewireFileCheck
{
    protected function checkComponent(string $file, Context $context): array
    {
        if (! str_contains($context->files->text($file), '#[Computed')) {
            return [];
        }
        $text = $context->files->phpText($file);
        if (preg_match_all('/#\[Computed\(([^)]*)\)\]/s', $text, $all, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === 0) {
            return [];
        }
        $out = [];
        foreach ($all as $m) {
            $args = $m[1][0];
            if (preg_match('/\bcache\s*:\s*true\b/', $args) === 1 && ! preg_match('/\bkey\s*:/', $args)) {
                $line = substr_count($text, "\n", 0, (int) $m[0][1]) + 1;
                $out[] = $this->finding(
                    Severity::High,
                    '#[Computed(cache: true)] with no key: Livewire keys it on the component and method names only, so every user reads the first user\'s value for an hour.',
                    'Add a key with the user or tenant (key: \'orders-\'.auth()->id()), or use persist: true for one component instance.',
                    $file,
                    $line,
                    $context->files->line($file, $line),
                );
            }
        }

        return $out;
    }
}
