<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Olgun\SecurityCheck\Checks\Code;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Finding;

/**
 * A fixture app with a Post model, a PostRequest form request and a PostController@update action on PUT /posts/{post}
 * behind `auth`; each fixture has its own namespace, because PHP loads a class once. Returns the findings of
 * missing-authorization as [severity, file, line, message].
 *
 * @param  array{attribute?: string, model?: string, authorize?: string, class?: string, request?: string, helpers?: string, controllerPath?: string, closed?: bool, methods?: list<string>, middleware?: string|list<string>, route?: Closure}  $options
 * @return list<array{0: string, 1: ?string, 2: ?int, 3: string}>
 */
function authorizationFindings(string $body, array $options = []): array
{
    $ns = 'Fx'.bin2hex(random_bytes(4));
    $controller = $options['controllerPath'] ?? 'app/Http/Controllers/PostController.php';
    $files = [
        'app/Models/Post.php' => "<?php\nnamespace $ns\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\n".($options['model'] ?? 'class Post extends Model {}')."\n",
        'app/Http/Requests/PostRequest.php' => "<?php\nnamespace $ns\\Http\\Requests;\nuse Illuminate\\Foundation\\Http\\FormRequest;\n"
            .'class PostRequest extends FormRequest { public function authorize(): bool { '.($options['authorize'] ?? 'return true;')." } }\n",
        $controller => "<?php\nnamespace $ns\\Http\\Controllers;\nuse $ns\\Models\\Post;\nuse $ns\\Http\\Requests\\PostRequest;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Gate;\n\n"
            ."class PostController\n{\n".($options['class'] ?? '')."\n    ".($options['attribute'] ?? '')."public function update(".($options['request'] ?? 'Request')." \$request, Post \$post)\n    {\n        $body\n    }\n"
            .($options['helpers'] ?? '')."}\n",
    ];
    $dir = makeApp($files);
    foreach (array_keys($files) as $file) {
        require_once "$dir/$file";
    }
    if (! ($options['closed'] ?? false)) {
        Route::post('register', fn () => 1);
    }
    $route = Route::match($options['methods'] ?? ['PUT'], 'posts/{post}', ["$ns\\Http\\Controllers\\PostController", 'update'])
        ->middleware($options['middleware'] ?? 'auth');
    if (isset($options['route'])) {
        ($options['route'])($route);
    }

    return array_map(static fn (Finding $f): array => [$f->severity->value, $f->file, $f->line, $f->message],
        app(Code\MissingAuthorization::class)->run(new Context(app())));
}

it('reports an update action behind auth that checks no authorization', function () {
    $found = authorizationFindings('$post->update($request->all());');

    expect(array_map(static fn (array $f): array => array_slice($f, 0, 3), $found))->toBe([['medium', 'app/Http/Controllers/PostController.php', 11]]);
    expect($found[0][3])->toStartWith('PUT /posts/{post} (PostController@update) is behind auth but checks no authorization for {post}');
});

it('reports the shapes that do not authorize', function (string $body, array $options) {
    expect(array_map(static fn (array $f): string => $f[0], authorizationFindings($body, $options)))->toBe(['medium']);
})->with([
    'a delete' => ['$post->delete();', ['methods' => ['DELETE']]],
    'a form request that returns true' => ['$post->update($request->validated());', ['request' => 'PostRequest']],
    'abort 404 is no authorization' => ['if (! $post->published) { abort(404); } $post->delete();', []],
    'the user only as a value' => ["\$post->update(['editor_id' => \$request->user()->id]);", []],
    'a helper with no check' => ['$this->save($post);', ['helpers' => "    private function save(Post \$post): void { \$post->save(); }\n"]],
    'only auth and verified middleware' => ['$post->delete();', ['middleware' => ['auth', 'verified']]],
]);

it('reports one finding for a route with PUT and PATCH', function () {
    $found = authorizationFindings('$post->update($request->all());', ['methods' => ['PUT', 'PATCH']]);

    expect($found)->toHaveCount(1)->and($found[0][3])->toStartWith('PUT|PATCH /posts/{post}');
});

it('reports an action once when two routes reach it', function () {
    $found = authorizationFindings('$post->update($request->all());', [
        'route' => static fn ($route) => Route::patch('api/posts/{post}', $route->getAction('uses'))->middleware('auth:sanctum'),
    ]);

    expect($found)->toHaveCount(1)->and($found[0][3])->toStartWith('PUT /posts/{post}');
});

it('gives Low when the app has no register route', function () {
    $found = authorizationFindings('$post->delete();', ['closed' => true]);

    expect(array_column($found, 0))->toBe(['low'])->and($found[0][3])->toEndWith('Low: the app has no register route, so each user was added by the owner.');
});

it('accepts each shape that authorizes', function (string $body, array $options) {
    expect(authorizationFindings($body, $options))->toBe([]);
})->with([
    'authorize()' => ["\$this->authorize('update', \$post); \$post->update(\$request->all());", []],
    'Gate::authorize()' => ["Gate::authorize('update', \$post); \$post->update(\$request->all());", []],
    'user can() with abort_unless' => ["abort_unless(\$request->user()->can('update', \$post), 403);", []],
    'cannot() then abort 403' => ["if (\$request->user()->cannot('update', \$post)) { abort(403); }", []],
    'owner compare' => ['if ($post->user_id !== auth()->id()) { throw new RuntimeException(); } $post->delete();', []],
    'is() with the user' => ['if (! $post->author()->is($request->user())) { return back(); } $post->delete();', []],
    'query through the user' => ['$request->user()->posts()->findOrFail($post->id)->delete();', []],
    'a helper that compares the owner' => ['$this->own($request, $post); $post->delete();',
        ['helpers' => "    private function own(Request \$request, Post \$post): void\n    {\n        abort_unless(\$post->user_id === \$request->user()->id, 404);\n    }\n"]],
    'a helper two levels deep' => ['$this->load($request, $post)->delete();',
        ['helpers' => "    private function load(Request \$r, Post \$p): Post { return \$this->mine(\$r, \$p); }\n    private function mine(Request \$r, Post \$p): Post { if (\$p->user_id != Auth::id()) { throw new Exception(); } return \$p; }\n"]],
    'a named guard helper' => ['$this->guardTeamMember($post); $post->delete();', []],
    'route can()' => ['$post->delete();', ['route' => static fn ($route) => $route->can('update', 'post')]],
    'route role middleware' => ['$post->delete();', ['middleware' => ['auth', 'role:editor']]],
    'route admin middleware' => ['$post->delete();', ['middleware' => ['auth', 'admin']]],
    'route scopeBindings()' => ['$post->delete();', ['route' => static fn ($route) => $route->scopeBindings()]],
    'route without auth (unprotected-routes reports it)' => ['$post->delete();', ['middleware' => 'web']],
    'authorizeResource() in the constructor' => ['$post->delete();', ['class' => "    public function __construct() { \$this->authorizeResource(Post::class, 'post'); }\n"]],
    'a form request with a policy check' => ['$post->update($request->validated());',
        ['request' => 'PostRequest', 'authorize' => "return \$this->user()->can('update', \$this->route('post'));"]],
    'a Can attribute' => ['$post->delete();', ['attribute' => "#[Can('update', 'post')] "]],
    'a Middleware attribute with can:' => ['$post->delete();', ['attribute' => "#[\\Illuminate\\Routing\\Attributes\\Middleware('can:update,post')] "]],
    'a model with a global scope' => ['$post->delete();',
        ['model' => "class Post extends Model { protected static function booted(): void { static::addGlobalScope('owner', fn (\$q) => \$q); } }"]],
    'a controller in vendor' => ['$post->delete();', ['controllerPath' => 'vendor/acme/blog/src/PostController.php']],
]);
