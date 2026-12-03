<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Olgun\SecurityCheck\Checks\Alpine;
use Olgun\SecurityCheck\Checks\Livewire;
use Olgun\SecurityCheck\Tests\Fixtures\Livewire\BillingPage;

function component(string $body): array
{
    return [...LIVEWIRE, 'app/Livewire/Thing.php' => "<?php\nuse Livewire\\Component;\nclass Thing extends Component\n{\n$body\n}\n"];
}

it('skips the Livewire checks in an app without Livewire', function () {
    expect(check(Livewire\ModelOnPublicProperty::class, ['app/A.php' => '<?php']))->toBe('skipped');
});

it('reports the property rules of the livewire-security scanner', function () {
    expect(severities(check(Livewire\ModelOnPublicProperty::class, component('    public Model $post;'))))->toBe(['low']);
    expect(severities(check(Livewire\IdentityPublicProperty::class, component('    public string $email = \'\';'))))->toBe(['low']);
    expect(severities(check(Livewire\PublicPageProps::class, component('    public array $props = [];'))))->toBe(['medium']);
    expect(check(Livewire\PublicPageProps::class, component("    #[Locked]\n    public array \$props = [];")))->toBe([]);
    expect(severities(check(Livewire\UrlWritableIdentifier::class, component("    #[Url]\n    public int \$postId = 0;"))))->toBe(['medium']);
    expect(severities(check(Livewire\UntypedPublicProperty::class, component('    public $title;'))))->toBe(['low']);
});

it('reports an action that writes a record without authorization, including when auth is commented out', function () {
    $unguarded = "    public function deletePost(int \$id): void\n    {\n        Post::findOrFail(\$id)->delete();\n    }";
    $commentedAuth = "    public function deletePost(int \$id): void\n    {\n        // \$this->authorize('delete', \$post);\n        Post::findOrFail(\$id)->delete();\n    }";
    $guarded = "    public function deletePost(int \$id): void\n    {\n        \$post = Post::findOrFail(\$id);\n        \$this->authorize('delete', \$post);\n        \$post->delete();\n    }";
    // The helper is above the action, so the action's own window does not hold the helper's Gate call.
    $helper = "    private function check(int \$id): Post\n    {\n        return Gate::authorize('x') ?? Post::find(\$id);\n    }\n    public function deletePost(int \$id): void\n    {\n        \$post = \$this->check(\$id);\n        \$post->delete();\n    }";
    $stateOnly = "    public function removeStep(int \$i): void\n    {\n        unset(\$this->steps[\$i]);\n    }";
    $hook = "    public function updatedTitle(): void\n    {\n        Post::first()->update(['t' => 1]);\n    }";
    expect(severities(check(Livewire\UnauthorizedMutator::class, component($unguarded))))->toBe(['high']);
    expect(severities(check(Livewire\UnauthorizedMutator::class, component($commentedAuth))))->toBe(['high']);
    foreach ([$guarded, $helper, $stateOnly, $hook] as $body) {
        expect(check(Livewire\UnauthorizedMutator::class, component($body)))->toBe([]);
    }
});

it('reports a cross-user computed cache with no key (single or multiline)', function () {
    expect(severities(check(Livewire\ComputedCacheWithoutKey::class, component("    #[Computed(cache: true)]\n    public function orders() {}"))))->toBe(['high']);
    expect(severities(check(Livewire\ComputedCacheWithoutKey::class, component("    #[Computed(\n        cache: true,\n    )]\n    public function orders() {}"))))->toBe(['high']);
    expect(check(Livewire\ComputedCacheWithoutKey::class, component("    #[Computed(cache: true, key: 'o')]\n    public function orders() {}")))->toBe([]);
});

it('reports a Livewire page behind middleware that the update endpoint does not repeat', function () {
    Route::aliasMiddleware('permission', Spatie\Permission\Middleware\PermissionMiddleware::class);
    Route::get('billing', BillingPage::class)->middleware('permission:manage billing');
    Route::get('plain', fn () => 1)->middleware('permission:x');
    expect(severities(check(Livewire\MiddlewareNotRepeated::class, LIVEWIRE)))->toBe(['medium']);

    // Once the resolved class of the alias is registered as persistent middleware, it stops flagging.
    $provider = "<?php\nuse Spatie\\Permission\\Middleware\\PermissionMiddleware;\nLivewire::addPersistentMiddleware([PermissionMiddleware::class]);\n";
    expect(check(Livewire\MiddlewareNotRepeated::class, [...LIVEWIRE, 'app/Providers/AppServiceProvider.php' => $provider]))->toBe([]);
});

it('reports unguarded #[On] Livewire event listeners that persist data', function () {
    $bad = "    #[On('order-paid')]\n    public function markPaid(int \$id): void\n    {\n        Order::findOrFail(\$id)->update(['paid' => true]);\n    }";
    $good = "    #[On('order-paid')]\n    public function markPaid(int \$id): void\n    {\n        \$order = Order::findOrFail(\$id);\n        \$this->authorize('update', \$order);\n        \$order->update(['paid' => true]);\n    }";
    expect(severities(check(Livewire\EventListenerAuth::class, component($bad))))->toBe(['high']);
    expect(check(Livewire\EventListenerAuth::class, component($good)))->toBe([]);
});

it('reports Livewire temporary_file_upload misconfigurations when WithFileUploads is used', function () {
    config(['livewire.temporary_file_upload' => ['rules' => null, 'middleware' => []]]);
    expect(severities(check(Livewire\FileUploadConfig::class, component('    use WithFileUploads;'))))->toBe(['medium', 'low']);
    config(['livewire.temporary_file_upload' => ['rules' => ['required', 'file', 'mimes:pdf'], 'middleware' => ['auth', 'throttle:30,1']]]);
    expect(check(Livewire\FileUploadConfig::class, component('    use WithFileUploads;')))->toBe([]);
});

it('reports secrets passed as mount parameters to lazy Livewire components', function () {
    $bad = '<livewire:invoice-panel :signed-url="$url" lazy />';
    $good = '<livewire:invoice-panel :invoice-id="$id" lazy /><livewire:invoice-panel :signed-url="$url" />';
    expect(severities(check(Livewire\LazyMountSecrets::class, [...LIVEWIRE, 'resources/views/a.blade.php' => $bad])))->toBe(['high']);
    expect(check(Livewire\LazyMountSecrets::class, [...LIVEWIRE, 'resources/views/a.blade.php' => $good]))->toBe([]);
});

it('reports partial livewire.payload config that silently disables omitted caps', function () {
    config(['livewire.payload' => ['max_size' => 2048 * 1024]]);
    expect(severities(check(Livewire\PayloadLimits::class, LIVEWIRE)))->toBe(['medium']);
    config(['livewire.payload' => ['max_size' => 1024 * 1024, 'max_nesting_depth' => 10, 'max_calls' => 50, 'max_components' => 200]]);
    expect(check(Livewire\PayloadLimits::class, LIVEWIRE))->toBe([]);
});

it('reports Livewire actions persisting with #[Validate] but no $this->validate() call', function () {
    $bad = "    #[Validate('required|email')]\n    public string \$email = '';\n    public function save(): void\n    {\n        User::create(['email' => \$this->email]);\n    }";
    $good = "    #[Validate('required|email')]\n    public string \$email = '';\n    public function save(): void\n    {\n        \$this->validate();\n        User::create(['email' => \$this->email]);\n    }";
    expect(severities(check(Livewire\ValidateAttributeWithoutCall::class, component($bad))))->toBe(['medium']);
    expect(check(Livewire\ValidateAttributeWithoutCall::class, component($good)))->toBe([]);
});

it('reports server data in Alpine expressions, respects safe_alpine_expressions and ignores Blade comments', function () {
    $blade = implode("\n", [
        '<button @click="buy(\'{{ $sku }}\')">a</button>',
        '<div x-data="{ a: {{ json_encode($a) }} }"></div>',
        '<x-link :href="route(\'a\', \'{{ $id }}\')">a</x-link>',
        '<div x-show="tab === \'{{ $tab }}\'"></div>',
        '<div x-show="{{ $when }}"></div>',
        '{{-- <button @click="buy(\'{{ $commented }}\')">x</button> --}}',
        '<span x-text="title"></span>',
    ]);
    config(['security-check.safe_alpine_expressions' => ['{{ $when }}' => 'Server-built constant condition']]);
    $found = check(Alpine\BladeInAlpineExpression::class, ['resources/views/a.blade.php' => $blade]);
    expect(array_column($found, 2))->toBe([1, 4]);
});

it('reports x-html (skipping DOMPurify), persisted secrets, and Alpine URL bindings (skipping Blade components & safe_url_functions)', function () {
    expect(severities(check(Alpine\XHtml::class, ['resources/views/a.blade.php' => '<div x-data><p x-html="body"></p><p x-html="DOMPurify.sanitize(body)"></p></div>'])))->toBe(['medium']);
    expect(severities(check(Alpine\PersistedSecret::class, ['resources/views/a.blade.php' => '<div x-data="{ token: $persist(\'\') }"></div>'])))->toBe(['medium']);
    expect(check(Alpine\PersistedSecret::class, ['resources/views/a.blade.php' => '<div x-data="{ tab: $persist(\'a\') }"></div>']))->toBe([]);

    config(['security-check.safe_url_functions' => ['safeUrl']]);
    $urls = implode("\n", [
        '<div x-data>',
        '<a :href="link">bad</a>',
        '<a :href="safeUrl(result.url)">sanitized</a>',
        '<x-form',
        '    :action="[\'save\']"',
        '>blade component prop</x-form>',
        '<x-nav :href="$url" />',
        '</div>',
    ]);
    expect(check(Alpine\UrlBinding::class, ['resources/views/a.blade.php' => $urls]))->toBe([['low', 'resources/views/a.blade.php', 2]]);
});

it('checks Livewire update route throttling in --strict mode', function () {
    makeApp(LIVEWIRE);
    $check = app(Livewire\LivewireUpdateThrottle::class);
    expect($check->applies(new Olgun\SecurityCheck\Context(app(), strict: false)))->toBeFalse();
    expect(array_map(static fn ($f): string => $f->severity->value, $check->run(new Olgun\SecurityCheck\Context(app(), strict: true))))
        ->toBe(['low']);

    makeApp([...LIVEWIRE, 'routes/web.php' => "<?php\nLivewire::setUpdateRoute(fn (\$h) => Route::post('/livewire/update', \$h)->middleware(['web', 'throttle:120,1']));\n"]);
    expect($check->run(new Olgun\SecurityCheck\Context(app(), strict: true)))->toBe([]);
});
