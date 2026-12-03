<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Routing\Route;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use Throwable;

/** Nested parent/child routes without scopeBindings() risk cross-tenant or cross-owner IDOR when resolving child models. */
final class ScopedRouteBindings extends DatabaseCheck
{
    private const PARENT_PARAMS = ['tenant', 'team', 'organization', 'org', 'workspace', 'account', 'project', 'user', 'company', 'site', 'store', 'shop'];

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['routes/', 'bootstrap/']);
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($context->router()->getRoutes()->getRoutes() as $route) {
            $params = $route->parameterNames();
            if (count($params) < 2) {
                continue;
            }
            // If the route handler declares parameters for the route placeholders and fewer than 2 are Eloquent Models,
            // Laravel will not perform parent-child implicit model binding on this route (e.g. scalar {tab} or {slug}).
            if (! $this->bindsMultipleModels($route, $params)) {
                continue;
            }
            $uri = ltrim($route->uri(), '/');

            // Explicitly disabled scoped bindings on a nested route.
            if (method_exists($route, 'preventsScopedBindings') && $route->preventsScopedBindings()) {
                $out[] = $this->finding(
                    Severity::Medium,
                    "/{$uri} explicitly disables scoped route bindings (withoutScopedBindings): child models are not verified to belong to the parent model.",
                    'Remove withoutScopedBindings() or explicitly authorize parent-child ownership inside the controller/policy.',
                    'routes',
                );

                continue;
            }

            // Laravel implicitly scopes nested bindings when a child parameter defines a custom key (e.g. {post:slug}).
            if (str_contains($uri, ':')) {
                continue;
            }
            if (method_exists($route, 'bindingFields')) {
                $childParams = array_slice($params, 1);
                if (array_intersect(array_keys((array) $route->bindingFields()), $childParams) !== []) {
                    continue;
                }
            }
            if (method_exists($route, 'enforcesScopedBindings') && $route->enforcesScopedBindings()) {
                continue;
            }

            $first = strtolower((string) $params[0]);
            if (! in_array($first, self::PARENT_PARAMS, true)) {
                continue;
            }

            $out[] = $this->finding(
                Severity::Low,
                "Nested route /{$uri} binds multiple models ({$params[0]}, {$params[1]}) without ->scopeBindings(): child records can be accessed across parents unless explicitly verified.",
                'Chain ->scopeBindings() on the route (or route group) AND authorize the child resource with a Policy.',
                'routes',
            );
        }

        return $out;
    }

    /** @param list<string> $routeParams */
    private function bindsMultipleModels(Route $route, array $routeParams): bool
    {
        try {
            $all = $route->signatureParameters();
        } catch (Throwable) {
            return true;
        }
        $matching = array_filter($all, static fn ($p): bool => in_array($p->getName(), $routeParams, true));
        if ($matching === []) {
            // Untyped closure (e.g. fn () => 1) or controller accepting only Request: fall back to URI parameter names.
            return true;
        }
        try {
            $models = $route->signatureParameters(Model::class);
        } catch (Throwable) {
            return true;
        }

        return count($models) >= 2;
    }
}
