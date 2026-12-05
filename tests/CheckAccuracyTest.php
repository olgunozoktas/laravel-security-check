<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Checks\Alpine;
use Olgun\SecurityCheck\Checks\Code;
use Olgun\SecurityCheck\Checks\Config;
use Olgun\SecurityCheck\Checks\Database;
use Olgun\SecurityCheck\Checks\Frontend;
use Olgun\SecurityCheck\SecretName;

// Each test: the shape that a check reported wrongly (or missed) and the shape that it must still report.

it('accepts unserialize() with an allowed_classes list, also on the next lines, and reads only its own statement', function () {
    $good = "<?php\n\$a = unserialize(\$x, ['allowed_classes' => [Foo::class]]);\n\$b = unserialize(\$x, [\n    'allowed_classes' => false,\n]);\n";
    expect(check(Code\UnsafeDeserialization::class, ['app/A.php' => $good]))->toBe([]);

    $bad = "<?php\n\$a = unserialize(\$x);\n"
        ."\$b = unserialize(\$y); \$c = f(['allowed_classes' => false]);\n"
        ."\$d = unserialize(\$z, ['allowed_classes' => false]); \$e = unserialize(\$w);\n";
    expect(check(Code\UnsafeDeserialization::class, ['app/A.php' => $bad]))
        ->toBe([['high', 'app/A.php', 2], ['high', 'app/A.php', 3], ['high', 'app/A.php', 4]]);
});

it('ignores the temporary path of an upload, and still reports its client-supplied name in a path', function () {
    $good = "<?php\n\$t = file_get_contents(\$request->file('f')->getRealPath());\n";
    expect(check(Code\PathTraversal::class, ['app/A.php' => $good]))->toBe([]);

    $bad = "<?php\nStorage::put('u/'.\$request->file('f')->getClientOriginalName(), \$data);\nfile_get_contents(\$request->input('p'));\n"
        ."Storage::put('u/'.\$request->file('f')?->getClientOriginalName(), \$data);\nStorage::put('u/'.\$request->file('docs')[0]->getClientOriginalName(), \$data);\n";
    expect(array_column(check(Code\PathTraversal::class, ['app/A.php' => $bad]), 2))->toBe([2, 3, 4, 5]);
});

it('clears taint for a URL that only the app router builds, and keeps it when input is joined to it', function () {
    $good = "<?php\nfunction a(\$request) {\n\$next = \$request->input('next');\n\$url = route('home', ['to' => \$next]);\nreturn redirect(\$url);\n}\n";
    expect(check(Code\OpenRedirect::class, ['app/A.php' => $good]))->toBe([]);

    $joined = "<?php\nfunction a(\$request) {\n\$next = \$request->input('next');\n\$url = route('home').\$next;\nreturn redirect(\$url);\n}\n";
    $fallback = "<?php\nfunction a(\$request) {\n\$next = \$request->input('next');\n\$url = route('home', ['a' => ')']) ?? \$next;\nreturn redirect(\$url);\n}\n";
    expect(severities(check(Code\OpenRedirect::class, ['app/A.php' => $joined])))->toBe(['medium']);
    expect(severities(check(Code\OpenRedirect::class, ['app/A.php' => $fallback])))->toBe(['medium']);
});

it('skips plain-text mail views and output that no user controls, and still reports user data', function () {
    $raw = "{!! \$body !!}\n";
    expect(check(Code\UnescapedBlade::class, ['resources/views/mail/welcome-text.blade.php' => $raw]))->toBe([]);
    expect(check(Code\UnescapedBlade::class, ['resources/views/emails/text/welcome.blade.php' => $raw]))->toBe([]);
    expect(check(Code\UnescapedBlade::class, ['resources/views/components/rich-text.blade.php' => $raw]))->not->toBe([]);

    $safe = "{!! csrf_field() !!}\n{!! method_field('PUT') !!}\n{!! e(\$name) !!}\n{!! route('home') !!}\n{!! \$slot !!}\n{!! __('Welcome') !!}\n";
    expect(check(Code\UnescapedBlade::class, ['resources/views/a.blade.php' => $safe]))->toBe([]);
    expect(array_column(check(Code\UnescapedBlade::class, ['resources/views/a.blade.php' => "<p>\n{!! \$user->bio !!}\n"]), 2))->toBe([2]);
});

it('reports {{ $user->name }} inside x-data, and accepts number-only and literal-only output', function () {
    $blade = implode("\n", [
        '<div x-data="{ name: \'{{ $user->name }}\' }"></div>',
        '<div x-data="{ n: {{ $items->count() }} }"></div>',
        '<div x-data="{ i: {{ $loop->index }} }"></div>',
        '<div x-data="{ open: {{ $isOpen ? \'true\' : \'false\' }} }"></div>',
        '<div x-show="steps.length > {{ App\Funnel::MIN_STEPS }}"></div>',
        '<b x-on:click="$dispatch(\'{{ \App\Sheet::OPEN }}\', { c: \'{{ App\Theme::PRESETS[\'ocean\'][$f] }}\', n: {{ (int) $post->id }} })"></b>',
        '<b x-on:click="pick(\'{{ $post->id }}\')"></b>',
    ]);
    // An id may be a string key: only (int) or @js() makes it safe.
    expect(array_column(check(Alpine\BladeInAlpineExpression::class, ['resources/views/a.blade.php' => $blade]), 2))->toBe([1, 7]);
});

it('checks a form request login by the code that type-hints it, and accepts flush + regenerate on logout', function () {
    $request = "<?php\nclass LoginRequest extends FormRequest {\n    public function authenticate(): void {\n        Auth::attempt(\$this->only('email', 'password'));\n    }\n}\n";
    $good = "<?php\nclass LoginController {\n    public function store(LoginRequest \$request) {\n        \$request->authenticate();\n        \$request->session()->regenerate();\n    }\n}\n";
    $bad = "<?php\nclass LoginController {\n    public function store(LoginRequest \$request) {\n        \$request->authenticate();\n    }\n}\n";
    $files = ['app/Http/Requests/LoginRequest.php' => $request];

    $strict = static function (array $app): array {
        makeApp($app);

        return array_map(
            static fn ($f): array => [$f->severity->value, $f->file, $f->line],
            app(Code\SessionFixation::class)->run(new Olgun\SecurityCheck\Context(app(), strict: true)),
        );
    };

    // Default mode: the session guard regenerates the session at login, so a form request login is no finding.
    expect(check(Code\SessionFixation::class, $files + ['app/Http/Controllers/LoginController.php' => $bad]))->toBe([])
        ->and(check(Code\SessionFixation::class, $files))->toBe([]);
    // Strict mode: a Low hint, unless the code that type-hints the request regenerates the session.
    expect($strict($files + ['app/Http/Controllers/LoginController.php' => $good]))->toBe([]);
    expect($strict($files + ['app/Http/Controllers/LoginController.php' => $bad]))
        ->toBe([['low', 'app/Http/Requests/LoginRequest.php', 4]]);
    expect($strict($files))->toBe([['low', 'app/Http/Requests/LoginRequest.php', 4]]);

    $logout = "<?php\nAuth::logout();\nsession()->flush();\nsession()->regenerate();\n";
    expect(check(Code\SessionFixation::class, ['app/Http/Controllers/LogoutController.php' => $logout]))->toBe([]);
});

it('reports role and permission in $fillable only on account and membership models', function () {
    $message = "<?php\nclass ChatMessage extends Model {\n    protected \$fillable = ['role', 'content'];\n}\n";
    expect(check(Database\SensitiveColumnsExposure::class, ['app/Models/ChatMessage.php' => $message]))->toBe([]);

    $user = "<?php\nclass User extends Authenticatable {\n    protected \$fillable = ['name', 'role'];\n}\n";
    $pivot = "<?php\nclass TeamMember extends Pivot {\n    protected \$fillable = ['role'];\n}\n";
    $pivotByParent = "<?php\nclass Seat extends Pivot {\n    protected \$fillable = ['permissions'];\n}\n";
    expect(severities(check(Database\SensitiveColumnsExposure::class, ['app/Models/User.php' => $user])))->toBe(['medium']);
    expect(severities(check(Database\SensitiveColumnsExposure::class, ['app/Models/TeamMember.php' => $pivot])))->toBe(['medium']);
    expect(severities(check(Database\SensitiveColumnsExposure::class, ['app/Models/Seat.php' => $pivotByParent])))->toBe(['medium']);
    $byPerson = "<?php\nclass ProjectAssignment extends Model {\n    protected \$fillable = ['project_id', 'user_id', 'role'];\n}\n";
    expect(severities(check(Database\SensitiveColumnsExposure::class, ['app/Models/ProjectAssignment.php' => $byPerson])))->toBe(['medium']);
});

it('matches secret names by whole word parts, not by substrings', function () {
    expect(SecretName::matches('resetToken', ['token']))->toBeTrue()
        ->and(SecretName::matches('OTP_CODE', ['otp']))->toBeTrue()
        ->and(SecretName::matches('apiKey', ['api key']))->toBeTrue()
        ->and(SecretName::matches('apikey', ['api key']))->toBeTrue()
        ->and(SecretName::matches('pins', ['pin']))->toBeTrue()
        ->and(SecretName::matches('shipping', ['pin']))->toBeFalse()
        ->and(SecretName::matches('footprint', ['otp']))->toBeFalse()
        ->and(SecretName::matches('spinnerId', ['pin']))->toBeFalse()
        ->and(SecretName::matches('keyApi', ['api key']))->toBeFalse()
        ->and(SecretName::matches('authtoken', ['token']))->toBeTrue()
        ->and(SecretName::matches('secretkey', ['secret']))->toBeTrue()
        ->and(SecretName::matches('spin', ['pin']))->toBeFalse();

    $good = "<?php\n\$shipping = array_rand(\$methods);\n\$mapping = rand(1, 3);\nif (\$footprint == \$x) {}\n";
    expect(check(Code\WeakCryptography::class, ['app/A.php' => $good]))->toBe([]);
    $bad = "<?php\n\$pin = rand(1000, 9999);\n\$resetToken = str_shuffle(\$chars);\nif (\$apiKey == \$given) {}\n";
    expect(severities(check(Code\WeakCryptography::class, ['app/A.php' => $bad])))->toBe(['high', 'high', 'high']);

    // A version nonce only orders edits: not a secret. Every other nonce still is.
    $version = "<?php\n\$element = ['id' => \$id, 'versionNonce' => rand(1, 999999999)];\n\$version_nonce = mt_rand();\n\$VERSION_NONCE = rand();\n";
    expect(check(Code\WeakCryptography::class, ['app/A.php' => $version]))->toBe([]);
    $nonces = "<?php\n\$nonce = rand();\n\$headers = ['cspNonce' => uniqid()];\n\$oauthNonce = str_shuffle(\$chars);\n";
    expect(severities(check(Code\WeakCryptography::class, ['app/A.php' => $nonces])))->toBe(['high', 'high', 'high']);

    expect(check(Frontend\JsWeakRandom::class, ['resources/js/a.ts' => "const spinnerId = Math.random();\n"]))->toBe([]);
    expect(severities(check(Frontend\JsWeakRandom::class, ['resources/js/a.ts' => "const otpCode = Math.random();\n"])))->toBe(['medium']);
});

it('wants the APP_KEY length of its cipher: 16 bytes for AES-128, 32 for AES-256', function () {
    config(['app.cipher' => 'AES-128-CBC', 'app.key' => 'base64:'.base64_encode(random_bytes(16))]);
    expect(check(Config\AppKey::class))->toBe([]);
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);
    expect(severities(check(Config\AppKey::class)))->toBe(['high']);
    config(['app.cipher' => 'AES-256-GCM', 'app.key' => 'base64:'.base64_encode(random_bytes(64))]);
    expect(severities(check(Config\AppKey::class)))->toBe(['high']);
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);
    expect(check(Config\AppKey::class))->toBe([]);
});

it('reads a <form> tag over several lines and the whole form up to </form>', function () {
    $multiLine = "<form\n    method=\"POST\"\n    action=\"{{ \$post->url }}\">\n    <input name=\"a\">\n</form>\n";
    expect(check(Code\FormsWithoutCsrf::class, ['resources/views/a.blade.php' => $multiLine]))->toBe([['medium', 'resources/views/a.blade.php', 1]]);

    $long = "<form method=\"POST\" action=\"/save\">\n".str_repeat("    <input name=\"f\">\n", 40)."    @csrf\n</form>\n";
    expect(check(Code\FormsWithoutCsrf::class, ['resources/views/a.blade.php' => $long]))->toBe([]);
    $twoForms = "<form method=\"POST\" action=\"/a\">\n@csrf\n</form>\n<form method=\"POST\" action=\"/b\">\n</form>\n";
    expect(array_column(check(Code\FormsWithoutCsrf::class, ['resources/views/a.blade.php' => $twoForms]), 2))->toBe([4]);
    $bothSafe = "<form method=\"POST\" action=\"/a\">\n@csrf\n</form>\n<form method=\"POST\" action=\"/b\">\n@csrf\n</form>\n";
    expect(check(Code\FormsWithoutCsrf::class, ['resources/views/a.blade.php' => $bothSafe]))->toBe([]);
});

it('reads an arrow function with a return type that always returns true', function () {
    expect(severities(check(Code\BroadcastChannels::class, ['routes/channels.php' => "<?php\nBroadcast::channel('orders.{id}', fn (User \$user, int \$id): bool => true);\n"])))->toBe(['high']);
    expect(check(Code\BroadcastChannels::class, ['routes/channels.php' => "<?php\nBroadcast::channel('orders.{id}', fn (User \$user, int \$id): bool => \$user->id === \$id);\n"]))->toBe([]);

    expect(severities(check(Code\WeakAuthorization::class, ['app/A.php' => "<?php\nGate::before(fn (User \$user): ?bool => true);\n"])))->toBe(['high']);
    expect(check(Code\WeakAuthorization::class, ['app/A.php' => "<?php\nGate::before(fn (User \$user): ?bool => \$user->isAdmin() ? true : null);\n"]))->toBe([]);

    expect(severities(check(Code\HorizonTelescopeAuth::class, ['app/Providers/HorizonServiceProvider.php' => "<?php\nHorizon::auth(fn (\$request): bool => true);\n"])))->toBe(['high']);
});

it('does not take a method named dump() for a debug call', function () {
    $good = "<?php\nclass Report {\n    public function dump(): array { return []; }\n    public static function &dd(): array { return []; }\n}\n";
    expect(check(Code\DebugLeftovers::class, ['app/Report.php' => $good]))->toBe([]);
    expect(severities(check(Code\DebugLeftovers::class, ['app/A.php' => "<?php\ndump(\$user);\n"])))->toBe(['medium']);
});

it('counts a rate limiter only in login code', function () {
    Route::post('login', fn () => 1);
    $export = "<?php\nclass ExportJob {\n    public function handle() { RateLimiter::hit('export'); }\n}\n";
    expect(severities(check(Code\LoginThrottle::class, ['app/Jobs/ExportJob.php' => $export])))->toBe(['medium']);

    $login = "<?php\nclass SessionController {\n    public function store() { RateLimiter::hit('login:'.\$ip); Auth::attempt(\$c); }\n}\n";
    expect(check(Code\LoginThrottle::class, ['app/Http/Controllers/SessionController.php' => $login]))->toBe([]);
});

it('reports a static key in Cache::flexible() and in a chosen store or tag set', function () {
    $bad = "<?php\n"
        ."Cache::flexible('dash', [5, 10], fn () => auth()->user()->orders);\n"
        ."Cache::store('redis')->remember('dash', 60, fn () => Auth::id());\n"
        ."Cache::tags(['team'])->remember('dash', 60, fn () => \$request->user());\n";
    expect(array_column(check(Code\UnscopedCacheKey::class, ['app/A.php' => $bad]), 2))->toBe([2, 3, 4]);

    $good = "<?php\nCache::flexible('dash:'.auth()->id(), [5, 10], fn () => auth()->user()->orders);\n";
    expect(check(Code\UnscopedCacheKey::class, ['app/A.php' => $good]))->toBe([]);
});
