<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Overriding one key of config('livewire.payload') silently clears the other three payload limits via shallow merge. */
final class PayloadLimits extends LivewireCheck
{
    private const REQUIRED_KEYS = ['max_size', 'max_nesting_depth', 'max_calls', 'max_components'];

    public function run(Context $context): array
    {
        $payload = $context->config('livewire.payload');
        if (! is_array($payload)) {
            return [];
        }

        $missing = [];
        foreach (self::REQUIRED_KEYS as $key) {
            if (! array_key_exists($key, $payload) || $payload[$key] === null) {
                $missing[] = $key;
            }
        }
        if ($missing === []) {
            return [];
        }

        return [$this->finding(
            Severity::Medium,
            'livewire.payload leaves '.implode(', ', $missing).' unset/null: shallow config merging disables omitted Livewire payload DoS limits.',
            'Define all four keys explicitly under payload in config/livewire.php (max_size, max_nesting_depth, max_calls, max_components).',
            'config/livewire.php',
        )];
    }
}
