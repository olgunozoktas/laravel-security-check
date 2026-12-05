<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Routing\Route;
use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;
use ReflectionClass;
use ReflectionFunctionAbstract;
use ReflectionMethod;
use ReflectionNamedType;
use Throwable;

/**
 * An insecure direct object reference (IDOR): a PUT, PATCH or DELETE route behind `auth` with a model in its URI
 * (`/posts/{post}`), and no authorization in the route, the controller, the action, its form request or the model.
 * Any signed-in user can then change or delete the record of another user. `unprotected-routes` reports the routes
 * with no `auth`; this check reads the routes behind it.
 *
 * The guards are tried in a fixed order (route, controller, action, form request, model), and the first one that
 * authorizes stops the search: the plain shape of the other router checks, with no new pattern.
 */
final class MissingAuthorization extends BaseCheck
{
    /** The route middleware that signs the user in. */
    private const AUTH = '/^auth(?:$|:|\.basic)|\\\\Authenticate$/';

    /** Route middleware that authorizes: a gate, a signature, a token ability, or an app middleware named for a role. */
    private const ROUTE_GUARD = '/^(?:can:|signed|abilit(?:y|ies):)|authori[sz]|signature|admin|owner|role|permission|polic|gate|staff|moderator/i';

    /** A call that authorizes, in an action, a constructor, a `middleware()` list or a form request. */
    private const AUTHORIZES = '/\bauthori[sz]\w*\s*\(|\b(?:ensure|check|verify|assert)\w*(?:Own|Access|Permission|Can|Belong|Allowed|Member|Team|Tenant)\w*\s*\(|->guard[A-Z]\w*\s*\(|Gate::|->(?:can|cannot|cant|tokenCan)\s*\(|\babort_(?:if|unless)\s*\(|\babort\s*\(\s*(?:403\b|Response::HTTP_FORBIDDEN)|AuthorizationException|AccessDeniedHttpException|\bpolicy\s*\(|[\'"]can:/i';

    /** The signed-in user. */
    private const USER = '(?:\bauth\(\)(?:->guard\([^)]*\))?->(?:id|user)\(\)|Auth::(?:id|user)\(\)|->user\(\)|\$this->user\b)';

    /** A model scope that limits each query to the user or the tenant. */
    private const MODEL_SCOPE = '/addGlobalScope\s*\(|#\[ScopedBy\b|BelongsToTenant|BelongsToTeam|BelongsToUser|OwnedBy/';

    public function group(): string { return 'code'; }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['routes/', 'bootstrap/', 'app/']);
    }

    public function run(Context $context): array
    {
        $base = $context->base().'/';
        $out = [];
        $seen = [];
        $routes = $context->router()->getRoutes()->getRoutes();
        // With no sign-up route, each user was added by the owner: a missing check is then Low.
        $signUp = array_filter($routes, static fn (Route $r): bool => in_array('POST', $r->methods(), true) && preg_match('#(?:^|/)register$#', $r->uri()) === 1) !== [];
        foreach ($routes as $route) {
            $methods = array_values(array_intersect($route->methods(), ['PUT', 'PATCH', 'DELETE']));
            if ($methods === [] || $this->routeAuthorizes($route)) {
                continue;
            }
            $action = $this->controllerMethod($route, $base);
            $models = $action === null ? [] : $this->boundModels($route, $action);
            if ($action === null || $models === [] || isset($seen[$action->class.'@'.$action->name])) {
                continue;
            }
            $seen[$action->class.'@'.$action->name] = true;
            if ($this->classAuthorizes($action, $base, $context) || $this->bodyAuthorizes($action, $base, $context)
                || $this->formRequestAuthorizes($action, $base, $context) || $this->modelsScoped($models, $base, $context)) {
                continue;
            }
            $file = substr((string) $action->getFileName(), strlen($base));
            $param = array_key_first($models);
            $out[] = $this->finding(
                $signUp ? Severity::Medium : Severity::Low,
                sprintf('%s /%s (%s@%s) is behind auth but checks no authorization for {%s}: any signed-in user can change or delete the %s of another user.%s',
                    implode('|', $methods), ltrim($route->uri(), '/'), class_basename($action->class), $action->name, $param, $param,
                    $signUp ? '' : ' Low: the app has no register route, so each user was added by the owner.'),
                "Call \$this->authorize('update', \$$param) or Gate::authorize() in the action, add ->can('update', '$param') to the route, or check the policy in the form request's authorize().",
                $file,
                (int) $action->getStartLine(),
            );
        }

        return $out;
    }

    /** The route has no `auth` (that is `unprotected-routes`), or a middleware authorizes, or bindings are scoped. */
    private function routeAuthorizes(Route $route): bool
    {
        $middleware = array_filter($route->gatherMiddleware(), 'is_string');
        $signedIn = array_filter($middleware, static fn (string $m): bool => preg_match(self::AUTH, $m) === 1);
        if ($signedIn === []) {
            return true;
        }
        foreach ($middleware as $m) {
            if (preg_match(self::AUTH, $m) !== 1 && preg_match(self::ROUTE_GUARD, $m) === 1) {
                return true;
            }
        }

        return method_exists($route, 'enforcesScopedBindings') && $route->enforcesScopedBindings();
    }

    /** The controller method of the route, when its class is in the app (not in vendor). */
    private function controllerMethod(Route $route, string $base): ?ReflectionMethod
    {
        $name = $route->getActionName();
        if ($name === 'Closure' || ! str_contains($name, '\\')) {
            return null;
        }
        [$class, $method] = array_pad(explode('@', $name, 2), 2, '__invoke');
        try {
            $reflection = new ReflectionMethod($class, $method);
        } catch (Throwable) {
            return null;
        }

        return $this->inApp($reflection->getFileName(), $base) ? $reflection : null;
    }

    /**
     * The route parameters that bind an Eloquent model, by name: `{post}` with `Post $post`.
     *
     * @return array<string, class-string<Model>>
     */
    private function boundModels(Route $route, ReflectionMethod $action): array
    {
        $names = $route->parameterNames();
        $models = [];
        foreach ($action->getParameters() as $parameter) {
            $type = $parameter->getType();
            if ($type instanceof ReflectionNamedType && ! $type->isBuiltin() && in_array($parameter->getName(), $names, true)
                && is_subclass_of($type->getName(), Model::class)) {
                $models[$parameter->getName()] = $type->getName();
            }
        }

        return $models;
    }

    /** The constructor or the static `middleware()` of the controller (or a parent in the app) authorizes. */
    private function classAuthorizes(ReflectionMethod $action, string $base, Context $context): bool
    {
        foreach (['__construct', 'middleware'] as $name) {
            $class = $action->getDeclaringClass();
            if ($class->hasMethod($name)) {
                $method = $class->getMethod($name);
                if ($this->inApp($method->getFileName(), $base) && preg_match(self::AUTHORIZES, $this->body($method, $base, $context)) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /** An attribute (`#[Can]`, `#[Authorize]`, a `#[Middleware('can:...')]`), an authorizing call or an owner check. */
    private function bodyAuthorizes(ReflectionMethod $action, string $base, Context $context): bool
    {
        foreach ($action->getAttributes() as $attribute) {
            $short = class_basename($attribute->getName());
            if (preg_match('/^(?:Can|Authorize|Gate)/', $short) === 1
                || ($short === 'Middleware' && preg_match('/can:|authori[sz]/i', implode(' ', array_map('strval', array_filter($attribute->getArguments(), 'is_string')))) === 1)) {
                return true;
            }
        }
        $body = $this->withHelpers($action, $base, $context);

        return preg_match(self::AUTHORIZES, $body) === 1 || self::checksOwner($body);
    }

    /**
     * The action's body and the bodies of the `$this->helper()` methods that it calls, two levels deep: an owner check
     * is often in a private helper (`$this->own($request, $post)`).
     */
    private function withHelpers(ReflectionMethod $action, string $base, Context $context): string
    {
        $class = $action->getDeclaringClass();
        $bodies = [$action->name => $this->body($action, $base, $context)];
        $next = [$action->name];
        for ($depth = 0; $depth < 2 && $next !== []; $depth++) {
            $calls = [];
            foreach ($next as $name) {
                preg_match_all('/\$this->(\w+)\s*\(/', $bodies[$name], $m);
                $calls = [...$calls, ...$m[1]];
            }
            $next = [];
            foreach (array_unique($calls) as $name) {
                if (isset($bodies[$name]) || ! $class->hasMethod($name)) {
                    continue;
                }
                $helper = $class->getMethod($name);
                if ($this->inApp($helper->getFileName(), $base)) {
                    $bodies[$name] = $this->body($helper, $base, $context);
                    $next[] = $name;
                }
            }
        }

        return implode("\n", $bodies);
    }

    /**
     * The user in a compare (`$post->user_id !== auth()->id()`, `$post->user()->is($request->user())`) or a query
     * through the user (`$request->user()->posts()->findOrFail($id)`).
     */
    private static function checksOwner(string $body): bool
    {
        $compare = '(?:[!=]==?|->is(?:Not)?\s*\()';

        return preg_match('/'.self::USER.'[^;{]*?'.$compare.'|'.$compare.'[^;{]*?'.self::USER.'|'.self::USER.'(?:->\w+)?->\w+\(\)->/', $body) === 1;
    }

    /** A type-hinted form request in the app whose `authorize()` does more than `return true`. */
    private function formRequestAuthorizes(ReflectionMethod $action, string $base, Context $context): bool
    {
        foreach ($action->getParameters() as $parameter) {
            $type = $parameter->getType();
            if (! $type instanceof ReflectionNamedType || $type->isBuiltin() || ! is_subclass_of($type->getName(), FormRequest::class)) {
                continue;
            }
            $request = new ReflectionClass($type->getName());
            if (! $request->hasMethod('authorize')) {
                continue;
            }
            $authorize = $request->getMethod('authorize');
            if (! $this->inApp($authorize->getFileName(), $base)) {
                continue;
            }
            $body = $this->body($authorize, $base, $context);
            if (preg_match('/function\s+authorize\s*\([^)]*\)\s*(?::\s*\??\w+\s*)?\{\s*return\s+true\s*;\s*\}/i', $body) !== 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Each bound model (or a trait or parent of it in the app) has a global scope for the user or the tenant.
     *
     * @param  array<string, class-string<Model>>  $models
     */
    private function modelsScoped(array $models, string $base, Context $context): bool
    {
        foreach ($models as $model) {
            $files = [];
            for ($class = new ReflectionClass($model); $class !== false; $class = $class->getParentClass()) {
                $files[] = $class->getFileName();
                foreach ($class->getTraits() as $trait) {
                    $files[] = $trait->getFileName();
                }
            }
            $scoped = false;
            foreach ($files as $file) {
                if ($this->inApp($file, $base) && preg_match(self::MODEL_SCOPE, $context->files->phpText(substr((string) $file, strlen($base)))) === 1) {
                    $scoped = true;
                    break;
                }
            }
            if (! $scoped) {
                return false;
            }
        }

        return true;
    }

    /** The method's source lines, comments stripped, strings kept. */
    private function body(ReflectionFunctionAbstract $method, string $base, Context $context): string
    {
        $start = (int) $method->getStartLine();
        $end = (int) $method->getEndLine();
        if ($start < 1 || $end < $start) {
            return '';
        }
        $lines = $context->files->phpLines(substr((string) $method->getFileName(), strlen($base)));

        return implode("\n", array_slice($lines, $start - 1, $end - $start + 1));
    }

    private function inApp(string|false $file, string $base): bool
    {
        return is_string($file) && str_starts_with($file, $base) && ! str_starts_with($file, $base.'vendor/');
    }
}
