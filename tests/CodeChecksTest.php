<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Olgun\SecurityCheck\Checks\Code;

it('reports raw SQL from request data as high, a built fragment as low, ignores comments and bindings', function () {
    $php = "<?php\n"
        ."DB::select(\"select * from users where name = '{\$request->name}'\");\n"
        ."\$q->whereRaw('not '.\$sql, \$bindings);\n"
        ."\$q->whereRaw('price > ?', [\$price]);\n"
        ."// DB::select(\"select * from users where id = {\$request->id}\");\n"
        ."DB::selectOne(sprintf('SELECT * FROM users WHERE email = %s', \$request->email));\n";
    expect(check(Code\RawSql::class, ['app/Q.php' => $php]))->toBe([
        ['high', 'app/Q.php', 2],
        ['low', 'app/Q.php', 3],
        ['high', 'app/Q.php', 6],
    ]);
});

it('reports {!! !!} of a value, JSON without JSON_HEX_TAG as low, skips safe output and Blade comments', function () {
    $blade = "{!! \$user->bio !!}\n"
        ."{!! json_encode(\$data) !!}\n"
        ."{!! json_encode(\$data, JSON_HEX_TAG) !!}\n"
        ."{!! csrf_field() !!}\n"
        ."{!! file_get_contents(resource_path('js/a.js')) !!}\n"
        ."{{-- Never render {!! \$user->bio !!} raw --}}\n";
    expect(check(Code\UnescapedBlade::class, ['resources/views/a.blade.php' => $blade]))
        ->toBe([['medium', 'resources/views/a.blade.php', 1], ['low', 'resources/views/a.blade.php', 2]]);
});

it('reports $guarded = [] as low, whole request or unguard() as medium, and skips comments and docs strings', function () {
    $files = [
        'app/Models/Post.php' => "<?php\n// Never use \$guarded = []\nclass Post { protected \$guarded = []; }\n",
        'app/Http/C.php' => "<?php\n/* Do not run ->update(\$request->all()) */\n\$doc = 'Avoid \$guarded = [] and ->update(\$request->all())';\nPost::create(\$request->all());\nModel::unguard();\nPost::create(\$request->validated());\n",
    ];
    expect(severities(check(Code\MassAssignment::class, $files)))->toBe(['medium', 'medium', 'low']);
});

it('reports state-changing routes without auth by risk, and skips guarded, public and framework routes', function () {
    Route::post('admin/users/delete', fn () => 1);
    Route::post('dev-login/{user}', fn () => 1);
    Route::post('contact', fn () => 1);
    Route::post('settings', fn () => 1)->middleware('auth');
    Route::post('login', fn () => 1);
    Route::put('storage/{path}', fn () => 1);
    Route::get('home', fn () => 1);
    $found = check(Code\UnprotectedRoutes::class);
    expect(severities($found))->toBe(['medium', 'high', 'low']);
});

it('lists CSRF exceptions, a wildcard as medium', function () {
    $app = "<?php\n\$middleware->validateCsrfTokens(except: [\n    'stripe/webhook',\n    'api/*',\n]);\n";
    expect(severities(check(Code\CsrfExceptions::class, ['bootstrap/app.php' => $app])))->toBe(['low', 'medium']);
});

it('lists CSRF exceptions of preventRequestForgery and validateCsrfTokens, named or positional', function (string $call) {
    $app = "<?php\n->withMiddleware(function (Middleware \$middleware) {\n    \$middleware->$call;\n})\n";
    expect(check(Code\CsrfExceptions::class, ['bootstrap/app.php' => $app]))->toBe([
        ['low', 'bootstrap/app.php', 3],
        ['low', 'bootstrap/app.php', 3],
    ]);
})->with([
    'preventRequestForgery named' => ["preventRequestForgery(except: ['logout', '/logout'])"],
    'preventRequestForgery positional' => ["preventRequestForgery(['logout', '/logout'])"],
    'preventRequestForgery after originOnly' => ["preventRequestForgery(originOnly: true, except: ['logout', '/logout'])"],
    'validateCsrfTokens named' => ["validateCsrfTokens(except: ['logout', '/logout'])"],
    'validateCsrfTokens positional' => ["validateCsrfTokens(['logout', '/logout'])"],
]);

it('finds no CSRF exception in preventRequestForgery without a list or in a comment', function () {
    $app = "<?php\n\$middleware->preventRequestForgery(originOnly: true);\n"
        ."// \$middleware->preventRequestForgery(except: ['logout']);\n"
        ."/* \$middleware->validateCsrfTokens(['logout']); */\n";
    expect(check(Code\CsrfExceptions::class, ['bootstrap/app.php' => $app]))->toBe([]);
});

it('reports a POST /login with no rate limit, and accepts throttle or RateLimiter', function () {
    Route::post('login', fn () => 1);
    expect(severities(check(Code\LoginThrottle::class)))->toBe(['medium']);
    expect(check(Code\LoginThrottle::class, ['app/Http/Requests/LoginRequest.php' => "<?php\n\$this->ensureIsNotRateLimited();\n"]))->toBe([]);
});

it('reports a stored upload in a file with no type rule', function () {
    $bad = "<?php\n\$path = \$request->file('a')->store('uploads');\n";
    $good = "<?php\n\$request->validate(['a' => 'mimes:pdf']);\n\$path = \$request->file('a')->store('uploads');\n";
    expect(severities(check(Code\UnvalidatedUploads::class, ['app/A.php' => $bad])))->toBe(['low']);
    expect(check(Code\UnvalidatedUploads::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports a POST form without @csrf, skips Livewire/Alpine forms and Blade comments', function () {
    $blade = "<form method=\"POST\" action=\"/a\">\n<input name=\"x\">\n</form>\n"
        ."<form method=\"POST\" action=\"/b\">\n@csrf\n</form>\n"
        ."<form method=\"POST\" wire:submit=\"save\">\n</form>\n"
        ."{{-- <form method=\"POST\" action=\"/commented\"></form> --}}\n";
    expect(check(Code\FormsWithoutCsrf::class, ['resources/views/f.blade.php' => $blade]))->toBe([['medium', 'resources/views/f.blade.php', 1]]);
});

it('reports env() outside config/ and ignores comments and quoted docs strings', function () {
    $php = "<?php\n// Never call env('COMMENTED')\n\$msg = \"Do not use env('IN_STRING')\";\n\$k = env('API_KEY');\n\$c = config('services.key');\n";
    expect(check(Code\EnvOutsideConfig::class, [
        'app/A.php' => $php,
        'resources/views/app.blade.php' => "@env('local')\n  <span>local</span>\n@endenv\n",
    ]))->toBe([['low', 'app/A.php', 4]]);
});

it('reports live secrets and remote DB credentials in PHP and JS, skipping placeholders and localhost', function () {
    expect(severities(check(Code\SecretsInCode::class, [
        'config/services.php' => "<?php\nreturn ['stripe' => 'sk_live_".str_repeat('a1', 12)."'];\n",
        'resources/js/cfg.ts' => "export const k = 'AIza".str_repeat('Ab12_', 7)."';\n",
        'config/db.php' => "<?php\n\$u = 'postgres://app:SuperS3cret99@db.example.com/prod';\n\$ok = 'postgres://app:SuperS3cret99@localhost/dev';\n",
    ])))->toBe(['high', 'high', 'high']);
    expect(check(Code\SecretsInCode::class, ['config/services.php' => "<?php\nreturn ['stripe' => env('STRIPE_SECRET')];\n"]))->toBe([]);
});

it('reports an upload stored under the browser\'s file name', function () {
    expect(severities(check(Code\ClientFileName::class, ['app/A.php' => "<?php\n\$f->storeAs('docs', \$f->getClientOriginalName());\n"])))->toBe(['medium']);
});

it('reports dynamic PHP code execution sinks and skips safe code', function () {
    $bad = "<?php\n"
        ."eval(\$code);\n"
        ."include \$request->input('page');\n"
        ."Blade::render(\$request->input('tpl'));\n"
        ."preg_replace('/foo/e', \$x, \$y);\n"
        ."call_user_func(\$request->input('fn'));\n";
    $good = "<?php\n// eval(\$code)\n\$doc = 'never use eval(\$x)';\npreg_replace_callback('/foo/', fn (\$m) => \$m[0], \$y);\n";
    expect(severities(check(Code\CodeExecution::class, ['app/A.php' => $bad])))->toBe(['high', 'high', 'high', 'high', 'high']);
    expect(check(Code\CodeExecution::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports OS command injection and accepts argument arrays or escapeshellarg()', function () {
    $bad = "<?php\n"
        ."shell_exec('ls ' . \$request->input('dir'));\n"
        ."exec(\"ping -c 1 {\$host}\");\n"
        ."\$out = `cat \$file`;\n"
        ."Process::run(\"git show \$ref\");\n";
    $good = "<?php\n"
        ."Process::run(['git', 'show', \$ref]);\n"
        ."exec('ls ' . escapeshellarg(\$dir));\n"
        ."\$command = sprintf('git -C %s status', escapeshellarg(\$dir));\n"
        ."@exec(\$command . ' 2>/dev/null', \$out, \$code);\n"
        ."class Health { private function system(array \$base): array { return \$base; } }\n"
        ."shell_exec('uptime');\n"
        ."\$msg = \"Use `{\$key}` in markdown and `\$disk` docs\";\n";
    expect(severities(check(Code\CommandInjection::class, ['app/A.php' => $bad])))->toBe(['high', 'medium', 'high', 'medium']);
    expect(check(Code\CommandInjection::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports debug leftovers in PHP and Blade, skipping comments and strings', function () {
    $files = [
        'app/A.php' => "<?php\n// dd(\$x);\n\$s = 'dump(\$y)';\nphpinfo();\ndd(\$user);\n",
        'resources/views/a.blade.php' => "{{-- @dd(\$x) --}}\n@dump(\$order)\n",
    ];
    expect(check(Code\DebugLeftovers::class, $files))->toBe([
        ['high', 'app/A.php', 4],
        ['medium', 'app/A.php', 5],
        ['medium', 'resources/views/a.blade.php', 2],
    ]);
});

it('reports disabled TLS verification and accepts verified clients', function () {
    $bad = "<?php\nHttp::withoutVerifying()->get('https://api.test');\n\$o = ['verify' => false];\ncurl_setopt(\$ch, CURLOPT_SSL_VERIFYPEER, false);\n";
    $good = "<?php\nHttp::get('https://api.test');\n\$o = ['verify' => true];\n";
    expect(severities(check(Code\InsecureTls::class, ['app/A.php' => $bad])))->toBe(['high', 'high', 'high']);
    expect(check(Code\InsecureTls::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports open redirects from request input and skips route/intended redirects and mail->to()', function () {
    $bad = "<?php\nreturn redirect(\$request->input('next'));\nreturn redirect()->away(\$request->url);\n";
    $good = "<?php\nreturn redirect()->intended('/dashboard');\nMail::to(\$request->email)->send(\$m);\n";
    expect(severities(check(Code\OpenRedirect::class, ['app/A.php' => $bad])))->toBe(['medium', 'medium']);
    expect(check(Code\OpenRedirect::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports path traversal from request input and accepts basename() or safe upload access', function () {
    $bad = "<?php\nfile_get_contents('/tmp/' . \$request->input('file'));\nreturn Storage::download(\$request->path);\n";
    $good = "<?php\nfile_get_contents('/tmp/' . basename(\$request->input('file')));\n\$f = \$request->file('avatar');\n";
    expect(severities(check(Code\PathTraversal::class, ['app/A.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\PathTraversal::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports SSRF when outbound HTTP uses request URLs directly', function () {
    $bad = "<?php\nHttp::get(\$request->input('url'));\ncurl_init(\$request->query('target'));\n";
    $good = "<?php\nHttp::get('https://api.example.test/items', ['q' => \$request->input('q')]);\n";
    expect(severities(check(Code\SsrfRequest::class, ['app/A.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\SsrfRequest::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports unsafe unserialize() and dynamic phar:// paths, accepting allowed_classes => false', function () {
    $bad = "<?php\n\$o = unserialize(\$raw);\nfile_exists('phar://' . \$path);\n";
    $good = "<?php\n\$o = unserialize(\$raw, ['allowed_classes' => false]);\n\$j = json_decode(\$raw, true);\n";
    expect(severities(check(Code\UnsafeDeserialization::class, ['app/A.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\UnsafeDeserialization::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports weak authorization patterns and skips safe gates and middleware', function () {
    $bad = "<?php\nAuth::loginUsingId(\$request->input('id'));\nGate::before(fn () => true);\nRoute::post('/x', fn () => 1)->withoutMiddleware('auth');\n";
    $good = "<?php\nGate::before(fn (\$u) => \$u->isSuperAdmin() ? true : null);\nAuth::login(\$user);\n";
    expect(severities(check(Code\WeakAuthorization::class, ['app/A.php' => $bad])))->toBe(['high', 'high', 'medium']);
    expect(check(Code\WeakAuthorization::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports weak cryptography, PRNG secrets, ECB mode and timing-unsafe comparisons', function () {
    $bad = "<?php\n"
        ."\$h = md5(\$password);\n"
        ."\$resetToken = uniqid();\n"
        ."openssl_encrypt(\$p, 'aes-256-ecb', \$k);\n"
        ."if (\$token == \$input) {}\n"
        ."if (\$expectedSignature === \$sig) {}\n";
    $good = "<?php\n"
        ."\$h = Hash::make(\$password);\n"
        ."\$resetToken = bin2hex(random_bytes(32));\n"
        ."if (hash_equals(\$expectedSignature, \$sig)) {}\n"
        ."if (\$token === null) {}\n";
    expect(severities(check(Code\WeakCryptography::class, ['app/A.php' => $bad])))->toBe(['high', 'high', 'high', 'high', 'medium']);
    expect(check(Code\WeakCryptography::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports XXE entity resolution flags and accepts safe XML parsing', function () {
    $bad = "<?php\nsimplexml_load_string(\$xml, 'SimpleXMLElement', LIBXML_NOENT);\nlibxml_disable_entity_loader(false);\n";
    $good = "<?php\nsimplexml_load_string(\$xml, 'SimpleXMLElement', LIBXML_NONET);\n";
    expect(severities(check(Code\XxeInjection::class, ['app/A.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\XxeInjection::class, ['app/A.php' => $good]))->toBe([]);
});

it('reports broadcast channels that unconditionally return true and accepts user checks', function () {
    $bad = "<?php\nBroadcast::channel('orders.{id}', fn (\$user, \$id) => true);\n";
    $good = "<?php\nBroadcast::channel('orders.{id}', fn (\$user, \$id) => (int) \$user->id === (int) \$id);\n";
    expect(severities(check(Code\BroadcastChannels::class, ['routes/channels.php' => $bad])))->toBe(['high']);
    expect(check(Code\BroadcastChannels::class, ['routes/channels.php' => $good]))->toBe([]);
});

it('reports session fixation on manual Auth::login/logout without regenerate/invalidate', function () {
    $bad = "<?php\nAuth::login(\$user);\nAuth::logout();\n";
    $good = "<?php\nAuth::login(\$user);\n\$request->session()->regenerate();\nAuth::logout();\n\$request->session()->invalidate();\n";
    // The session guard regenerates the session at login: only the logout is a default finding.
    expect(check(Code\SessionFixation::class, ['app/Http/Controllers/AuthController.php' => $bad]))
        ->toBe([['medium', 'app/Http/Controllers/AuthController.php', 3]]);
    expect(check(Code\SessionFixation::class, ['app/Http/Controllers/AuthController.php' => $good]))->toBe([]);
});

it('gives the login half of session-fixation only as a Low hint in strict mode', function () {
    $file = 'app/Http/Controllers/AuthController.php';
    $login = "<?php\nAuth::login(\$user);\nAuth::logout();\n";
    $guard = "<?php\nif (Auth::guard('web')->attempt(\$credentials)) {\n    return redirect('/');\n}\n";
    $byId = "<?php\nauth()->loginUsingId(\$id);\n";

    expect(check(Code\SessionFixation::class, [$file => $guard]))->toBe([])
        ->and(check(Code\SessionFixation::class, [$file => $byId]))->toBe([]);

    $strict = static function (string $text) use ($file): array {
        makeApp([$file => $text]);

        return array_map(
            static fn ($f): array => [$f->severity->value, $f->line],
            app(Code\SessionFixation::class)->run(new Olgun\SecurityCheck\Context(app(), strict: true)),
        );
    };
    expect($strict($login))->toBe([['low', 2], ['medium', 3]])
        ->and($strict($guard))->toBe([['low', 2]])
        ->and($strict($byId))->toBe([['low', 2]]);
});

it('reports unscoped static Cache::remember keys when callbacks read auth()', function () {
    $bad = "<?php\nCache::remember('dashboard', 60, fn () => auth()->user()->invoices);\n";
    $good = "<?php\nCache::remember('dashboard:' . auth()->id(), 60, fn () => auth()->user()->invoices);\n";
    expect(severities(check(Code\UnscopedCacheKey::class, ['app/Services/Dash.php' => $bad])))->toBe(['high']);
    expect(check(Code\UnscopedCacheKey::class, ['app/Services/Dash.php' => $good]))->toBe([]);
});

it('reports secrets written to logs or visible Laravel Context::add()', function () {
    $bad = "<?php\nLog::info('payload', \$request->all());\nLog::debug('pw', ['p' => \$password]);\nContext::add('api_token', \$tok);\n";
    $good = "<?php\nLog::info('ok', ['id' => \$order->id]);\nContext::addHidden('api_token', \$tok);\n";
    expect(severities(check(Code\SensitiveDataInLogs::class, ['app/Http/C.php' => $bad])))->toBe(['medium', 'medium', 'medium']);
    expect(check(Code\SensitiveDataInLogs::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports queued jobs with sensitive properties missing ShouldBeEncrypted', function () {
    $bad = "<?php\nclass SyncKey implements ShouldQueue {\n    public function __construct(public string \$apiSecret) {}\n}\n";
    $good = "<?php\nclass SyncKey implements ShouldQueue, ShouldBeEncrypted {\n    public function __construct(public string \$apiSecret) {}\n}\n";
    expect(severities(check(Code\UnencryptedSensitiveJob::class, ['app/Jobs/SyncKey.php' => $bad])))->toBe(['medium']);
    expect(check(Code\UnencryptedSensitiveJob::class, ['app/Jobs/SyncKey.php' => $good]))->toBe([]);
});

it('reports non-expiring URL::signedRoute() for sensitive flows and accepts temporarySignedRoute()', function () {
    $bad = "<?php\n\$u = URL::signedRoute('magic.login', ['user' => \$id]);\n";
    $good = "<?php\n\$u = URL::temporarySignedRoute('magic.login', now()->addMinutes(15), ['user' => \$id]);\n";
    expect(severities(check(Code\NonExpiringSignedUrl::class, ['app/Http/C.php' => $bad])))->toBe(['medium']);
    expect(check(Code\NonExpiringSignedUrl::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports variable overwrite via extract() without EXTR_SKIP or 1-arg parse_str()', function () {
    $bad = "<?php\nextract(\$request->all());\nparse_str(\$query);\n";
    $good = "<?php\n"
        ."class Extractor { public function extract(array \$links): array { return \$links; } }\n"
        ."extract(\$safe, EXTR_SKIP);\n"
        ."parse_str(\$query, \$out);\n"
        ."parse_str((string) parse_url(\$url, PHP_URL_QUERY), \$parsed);\n";
    expect(severities(check(Code\VariableOverwrite::class, ['app/Http/C.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\VariableOverwrite::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports SVG upload rules and ZipSlip extractTo() without path checks', function () {
    expect(severities(check(Code\SvgUploadAllowed::class, ['app/Http/C.php' => "<?php\n\$r->validate(['logo' => 'mimes:png,svg']);\n"])))->toBe(['medium']);
    expect(check(Code\SvgUploadAllowed::class, ['app/Http/C.php' => "<?php\n\$r->validate(['logo' => 'mimes:png,webp']);\nreturn response(\$svg)->header('Content-Type', 'image/svg+xml');\n"]))->toBe([]);

    $badZip = "<?php\n\$zip = new ZipArchive();\n\$zip->extractTo(\$dest);\n";
    $goodZip = "<?php\nfor (\$i=0; \$i<\$zip->numFiles; \$i++) { if (str_contains(\$zip->getNameIndex(\$i), '..')) abort(400); }\n\$zip->extractTo(\$dest);\n";
    expect(severities(check(Code\ZipSlip::class, ['app/Services/Import.php' => $badZip])))->toBe(['high']);
    expect(check(Code\ZipSlip::class, ['app/Services/Import.php' => $goodZip]))->toBe([]);
});

it('reports webhook routes whose controller has no signature verification', function () {
    $dir = makeApp([
        'app/Http/Controllers/UnsignedWebhookController.php' => "<?php\nnamespace App\\Http\\Controllers;\nclass UnsignedWebhookController { public function __invoke() { return 'ok'; } }\n",
        'app/Http/Controllers/SignedWebhookController.php' => "<?php\nnamespace App\\Http\\Controllers;\nclass SignedWebhookController { public function __invoke() { return hash_equals('a', 'b'); } }\n",
        'app/Http/Controllers/HelperVerifiedWebhookController.php' => "<?php\nnamespace App\\Http\\Controllers;\nclass HelperVerifiedWebhookController { public function __invoke(\$request) { if (! WebhookVerifier::verifies(\$request)) abort(403); return 'ok'; } }\n",
    ]);
    require_once $dir.'/app/Http/Controllers/UnsignedWebhookController.php';
    require_once $dir.'/app/Http/Controllers/SignedWebhookController.php';
    require_once $dir.'/app/Http/Controllers/HelperVerifiedWebhookController.php';

    Route::post('stripe/webhook', App\Http\Controllers\UnsignedWebhookController::class);
    Route::post('webhooks/public', App\Http\Controllers\UnsignedWebhookController::class)->middleware('web');
    Route::post('settings/webhooks', App\Http\Controllers\UnsignedWebhookController::class)->middleware(['web', 'auth', 'verified']);
    Route::post('api/webhooks', App\Http\Controllers\UnsignedWebhookController::class)->middleware(['auth:sanctum']);
    Route::post('github/webhook', App\Http\Controllers\SignedWebhookController::class);
    Route::post('webhooks/media', App\Http\Controllers\HelperVerifiedWebhookController::class);

    $check = app(Code\WebhookSignature::class);
    $found = $check->run(new Olgun\SecurityCheck\Context(app()));
    expect(array_map(static fn ($f): string => $f->severity->value.':'.$f->file, $found))
        ->toBe([
            'high:app/Http/Controllers/UnsignedWebhookController.php',
            'high:app/Http/Controllers/UnsignedWebhookController.php',
        ]);
});

it('reports Filament User missing FilamentUser::canAccessPanel() or returning true unconditionally', function () {
    $composer = json_encode(['require' => ['filament/filament' => '^3.0']]);
    expect(severities(check(Code\FilamentAdminAccess::class, [
        'composer.json' => $composer,
        'app/Models/User.php' => "<?php\nclass User extends Authenticatable {}\n",
    ])))->toBe(['high']);

    expect(severities(check(Code\FilamentAdminAccess::class, [
        'composer.json' => $composer,
        'app/Models/User.php' => "<?php\nclass User extends Authenticatable implements FilamentUser { public function canAccessPanel(Panel \$p): bool { return true; } }\n",
    ])))->toBe(['high']);

    expect(check(Code\FilamentAdminAccess::class, [
        'composer.json' => $composer,
        'app/Models/User.php' => "<?php\nclass User extends Authenticatable implements FilamentUser { public function canAccessPanel(Panel \$p): bool { return \$this->is_admin; } }\n",
    ]))->toBe([]);
});

it('reports unconditional Horizon/Telescope/Pulse dashboard gates', function () {
    $bad = "<?php\nHorizon::auth(fn () => true);\nGate::define('viewPulse', fn () => true);\n";
    $good = "<?php\nHorizon::auth(fn (\$req) => \$req->user()?->is_admin === true);\n";
    expect(severities(check(Code\HorizonTelescopeAuth::class, ['app/Providers/HorizonServiceProvider.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Code\HorizonTelescopeAuth::class, ['app/Providers/HorizonServiceProvider.php' => $good]))->toBe([]);
});

it('reports Octane singletons capturing request/user and mutable static per-request properties', function () {
    $composer = json_encode(['require' => ['laravel/octane' => '^2.0']]);
    $bad = "<?php\nclass AppServiceProvider {\n    public static ?User \$currentUser = null;\n    public function register() { \$this->app->singleton(Svc::class, fn (\$app) => new Svc(\$app['request'])); }\n}\n";
    $good = "<?php\nclass AppServiceProvider {\n    public function register() { \$this->app->scoped(Svc::class, fn (\$app) => new Svc(\$app['request'])); }\n}\n";
    expect(severities(check(Code\OctaneStateLeak::class, ['composer.json' => $composer, 'app/Providers/AppServiceProvider.php' => $bad])))->toBe(['high', 'medium']);
    expect(check(Code\OctaneStateLeak::class, ['composer.json' => $composer, 'app/Providers/AppServiceProvider.php' => $good]))->toBe([]);
});

it('reports password-reset and OTP POST endpoints missing throttle middleware', function () {
    Route::post('forgot-password', fn () => 1);
    Route::post('verify-otp', fn () => 1)->middleware('throttle:6,1');
    expect(severities(check(Code\SensitiveEndpointThrottle::class)))->toBe(['medium']);
});

it('reads the route closure: one that only aborts, or that calls RateLimiter, needs no throttle middleware', function () {
    $routes = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\Facades\\RateLimiter;\n\n"
        ."Route::post('forgot-password', fn () => abort(404))->name('password.email');\n"
        ."Route::post('reset-password', function () {\n    abort(404);\n});\n"
        ."Route::post('email/verification-notification', fn () => abort_if(true, 403));\n"
        ."Route::post('send-otp', function () {\n    if (RateLimiter::tooManyAttempts('otp:'.request()->ip(), 5)) {\n        abort(429);\n    }\n    RateLimiter::hit('otp:'.request()->ip());\n});\n"
        ."Route::post('verify-otp', fn () => 1);\n"
        ."Route::post('magic-link', fn () => abort_unless(config('auth.magic'), 404));\n";
    $dir = makeApp(['routes/web.php' => $routes]);
    require $dir.'/routes/web.php';

    $findings = app(Code\SensitiveEndpointThrottle::class)->run(new Olgun\SecurityCheck\Context(app()));
    $uris = array_map(static fn ($f): string => explode(' ', $f->message)[1], $findings);
    sort($uris);
    // A closure that aborts only on a condition can be live: it stays reported.
    expect($uris)->toBe(['/magic-link', '/verify-otp']);
});

it('reports environment checks bypassing auth or webhook verification', function () {
    $bad = "<?php\nif (config('app.env') !== 'production') {\n    return true;\n}\nif (app()->isLocal()) {\n    return \$next(\$request);\n}\n";
    $good = "<?php\nabort_unless(app()->environment('local'), 404);\nif (! hash_equals(\$expected, \$sig)) { abort(403); }\nreturn \$next(\$request);\n";
    expect(severities(check(Code\EnvAuthBypass::class, ['app/Http/Middleware/VerifyWebhook.php' => $bad])))->toBe(['high', 'medium']);
    expect(check(Code\EnvAuthBypass::class, ['app/Http/Middleware/VerifyWebhook.php' => $good]))->toBe([]);
});
