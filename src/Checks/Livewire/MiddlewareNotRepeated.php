<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/**
 * A Livewire page behind `permission:`, `role:` or `password.confirm`: those do not run again on Livewire's update endpoint
 * (only the persistent list does: Authenticate, Authorize, SubstituteBindings, Sanctum, Jetstream), so each later action
 * skips that check (livewire-security, rule 5).
 */
final class MiddlewareNotRepeated extends LivewireCheck
{
    private const NOT_PERSISTENT = '/^(permission:|role:|role_or_permission:|password\.confirm|Illuminate\\\\Auth\\\\Middleware\\\\RequirePassword)/';

    public function run(Context $context): array
    {
        $persistent = $this->persistentMiddleware($context);
        $aliases = [];
        if (method_exists($context->router(), 'getMiddleware')) {
            foreach ((array) $context->router()->getMiddleware() as $alias => $target) {
                if (is_string($alias) && is_string($target)) {
                    $aliases[$alias] = ltrim($target, '\\');
                }
            }
        }
        $persistentSet = [];
        foreach ($persistent as $entry) {
            $persistentSet[$entry] = true;
            if (isset($aliases[$entry])) {
                $persistentSet[$aliases[$entry]] = true;
            }
        }
        $out = [];
        foreach ($context->router()->getRoutes()->getRoutes() as $route) {
            $action = (string) $route->getActionName();
            $isLivewire = is_subclass_of(explode('@', $action)[0], \Livewire\Component::class) || str_contains($action, 'Livewire');
            if (! $isLivewire) {
                continue;
            }
            foreach (array_filter($route->gatherMiddleware(), 'is_string') as $middleware) {
                if (preg_match(self::NOT_PERSISTENT, $middleware) !== 1) {
                    continue;
                }
                $base = ltrim(explode(':', $middleware)[0], '\\');
                $resolved = $aliases[$base] ?? null;
                if (isset($persistentSet[$base]) || ($resolved !== null && isset($persistentSet[$resolved]))) {
                    continue;
                }
                $out[] = $this->finding(Severity::Medium, "/{$route->uri()} is a Livewire page behind \"$middleware\", which does not run again on the update endpoint: a later action skips that check.",
                    'Check it again inside each action ($this->authorize(...)), or register the middleware with Livewire::addPersistentMiddleware().', 'routes', null, $middleware);
            }
        }

        return $out;
    }

    /** @return list<string> */
    private function persistentMiddleware(Context $context): array
    {
        if (class_exists(\Livewire\Livewire::class) && method_exists(\Livewire\Livewire::class, 'getPersistentMiddleware')) {
            return array_values(array_map(static fn ($m): string => ltrim((string) $m, '\\'), (array) \Livewire\Livewire::getPersistentMiddleware()));
        }

        // Static fallback when running without livewire/livewire installed (e.g. unit fixtures).
        $found = [];
        foreach ($context->files->listAll(['app/Providers'], ['.php']) as $file) {
            $text = $context->files->phpText($file);
            if (! str_contains($text, 'addPersistentMiddleware')) {
                continue;
            }
            $imports = [];
            if (preg_match_all('/^\s*use\s+([A-Za-z0-9_\\\\]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*;/m', $text, $im, PREG_SET_ORDER) > 0) {
                foreach ($im as $row) {
                    $fqcn = ltrim($row[1], '\\');
                    $short = $row[2] ?? substr((string) strrchr('\\'.$fqcn, '\\'), 1);
                    $imports[$short] = $fqcn;
                }
            }
            if (preg_match_all('/addPersistentMiddleware\s*\(\s*\[(.*?)\]\s*\)/s', $text, $calls) > 0) {
                foreach ($calls[1] as $body) {
                    if (preg_match_all('/([A-Za-z0-9_\\\\]+)::class|[\'"]([^\'"]+)[\'"]/', $body, $items, PREG_SET_ORDER) > 0) {
                        foreach ($items as $item) {
                            $token = $item[1] !== '' ? ltrim($item[1], '\\') : ltrim($item[2], '\\');
                            $found[] = $imports[$token] ?? $token;
                        }
                    }
                }
            }
        }

        return array_values(array_unique($found));
    }
}
