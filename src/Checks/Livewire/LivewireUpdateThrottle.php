<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Strict mode: checks whether the Livewire update endpoint carries throttle middleware (valid snapshots are unthrottled by default). */
final class LivewireUpdateThrottle extends LivewireCheck
{
    public function applies(Context $context): bool
    {
        return $context->strict && parent::applies($context);
    }

    public function run(Context $context): array
    {
        foreach ($context->router()->getRoutes()->getRoutes() as $route) {
            if (! str_contains($route->uri(), 'livewire') || ! str_contains($route->uri(), 'update')) {
                continue;
            }
            $mw = implode(',', array_filter($route->gatherMiddleware(), 'is_string'));
            if (str_contains($mw, 'throttle')) {
                return [];
            }
        }

        // listAll(): under --diff the throttled update route may sit in an unchanged file.
        foreach ($context->files->listAll(['routes', 'app/Providers', 'bootstrap'], ['.php']) as $file) {
            $text = $context->files->phpText($file);
            if (str_contains($text, 'setUpdateRoute') && str_contains($text, 'throttle')) {
                return [];
            }
        }

        return [$this->finding(
            Severity::Low,
            'Livewire\'s update endpoint has no server-side throttle middleware: a valid snapshot can be replayed in a tight loop to exhaust CPU/DB resources.',
            'Register Livewire::setUpdateRoute(fn ($handle) => Route::post(\'/livewire/update\', $handle)->middleware([\'web\', \'throttle:120,1\'])) or rate-limit it at the reverse proxy.',
            'routes',
        )];
    }
}
