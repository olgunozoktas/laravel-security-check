<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Olgun\SecurityCheck\Checks\Code;
use Olgun\SecurityCheck\Checks\Config;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\SecurityStandards;

// Each test: the shapes that a new check must report, and the safe shapes that it must not report.

it('reports password rules that accept fewer than 8 characters', function () {
    $bad = "<?php\nclass RegisterRequest {\n    public function rules(): array {\n        return [\n"
        ."            'password' => 'required|string|min:6|confirmed',\n"   // 5
        ."            'new_password' => [\n"                                  // 6
        ."                'required',\n"
        ."                'between:4,64',\n"
        ."            ],\n"
        ."        ];\n    }\n"
        ."    public function boot() { Password::defaults(fn () => Password::min(6)); }\n"   // 12
        ."    public function other() { return ['password' => ['required', new Password(7)]]; }\n"   // 13
        ."}\n";
    expect(check(Code\WeakPasswordRules::class, ['app/Http/Requests/RegisterRequest.php' => $bad]))->toBe([
        ['medium', 'app/Http/Requests/RegisterRequest.php', 5],
        ['medium', 'app/Http/Requests/RegisterRequest.php', 6],
        ['medium', 'app/Http/Requests/RegisterRequest.php', 12],
        ['medium', 'app/Http/Requests/RegisterRequest.php', 13],
    ]);

    $livewire = "<?php\nclass Register {\n    #[Validate('required|min:6')]\n    public string \$password = '';\n"
        ."    #[Validate('required|min:3')]\n    public string \$name = '';\n}\n";
    expect(check(Code\WeakPasswordRules::class, ['app/Livewire/Register.php' => $livewire]))->toBe([['medium', 'app/Livewire/Register.php', 3]]);
});

it('accepts strong password rules, Password objects in the list, login forms and other fields', function () {
    $good = "<?php\nreturn [\n"
        ."    'password' => 'required|string|min:8|confirmed',\n"
        ."    'password' => ['required', 'min:6', Password::defaults()],\n"
        ."    'password' => [\n        'required',\n        Password::min(12)->uncompromised(),\n    ],\n"
        ."    'current_password' => 'required|min:4',\n"
        ."    'password_confirmation' => 'required|min:4',\n"
        ."    'pin' => 'required|size:4',\n"
        ."];\nPassword::defaults(fn () => Password::min(10));\n";
    expect(check(Code\WeakPasswordRules::class, ['app/Rules.php' => $good]))->toBe([]);

    $login = "<?php\nclass LoginRequest { public function rules() { return ['password' => 'required|min:6']; } }\n";
    expect(check(Code\WeakPasswordRules::class, ['app/Http/Requests/Auth/LoginRequest.php' => $login]))->toBe([]);
});

it('reports markdown rendered with CommonMark defaults, high for request data', function () {
    $php = "<?php\n"
        ."\$html = Str::markdown(\$post->body);\n"                                   // 2 medium
        ."\$html = Str::inlineMarkdown(\$request->input('bio'));\n"                  // 3 high
        ."\$html = str(\$comment->text)->markdown();\n"                              // 4 medium
        ."\$c = new CommonMarkConverter();\n"                                        // 5 medium
        ."\$t = \$request->input('t');\n"
        ."\$html = Str::markdown(\$t, ['html_input' => 'strip']);\n";                 // 7 high: unsafe links stay
    expect(check(Code\UnsafeMarkdown::class, ['app/Http/Controllers/PostController.php' => $php]))->toBe([
        ['medium', 'app/Http/Controllers/PostController.php', 2],
        ['high', 'app/Http/Controllers/PostController.php', 3],
        ['medium', 'app/Http/Controllers/PostController.php', 4],
        ['medium', 'app/Http/Controllers/PostController.php', 5],
        ['high', 'app/Http/Controllers/PostController.php', 7],
    ]);

    $blade = "<div>{!! Str::markdown(\$post->body) !!}</div>\n<div>{{ Str::markdown(\$post->body) }}</div>\n";
    expect(check(Code\UnsafeMarkdown::class, ['resources/views/post.blade.php' => $blade]))->toBe([['medium', 'resources/views/post.blade.php', 1]]);
});

it('accepts safe markdown options, literal text, sanitized output, mail views and Filament columns', function () {
    $good = "<?php\n"
        ."\$a = Str::markdown(\$post->body, ['html_input' => 'strip', 'allow_unsafe_links' => false]);\n"
        ."\$b = Str::markdown(\$x, [\n    'html_input' => 'escape',\n    'allow_unsafe_links' => false,\n]);\n"
        ."\$o = ['html_input' => 'strip', 'allow_unsafe_links' => false];\n"
        ."\$c = Str::markdown(\$x, \$o);\n"
        ."\$d = Str::markdown('**Welcome**');\n"
        ."\$e = Purify::clean(Str::markdown(\$x));\n"
        ."\$f = Str::markdown(__('terms.body'));\n"
        ."return (new MailMessage)->markdown('emails.order', ['order' => \$order]);\n"
        ."TextColumn::make('body')->markdown();\n"
        ."public function markdown(\$text) {}\n";
    expect(check(Code\UnsafeMarkdown::class, ['app/Safe.php' => $good]))->toBe([]);
});

it('reports a regex pattern built from request data without preg_quote()', function () {
    $bad = "<?php\nclass SearchController {\n    public function index(Request \$request) {\n"
        ."        preg_match('/'.\$request->input('q').'/', \$text);\n"            // 4
        ."        \$q = \$request->query('q');\n"
        ."        \$rows = preg_grep(\"/{\$q}/i\", \$rows);\n"                       // 6
        ."        return Str::isMatch('/^'.\$q.'/', \$name);\n"                       // 7
        ."    }\n}\n";
    expect(check(Code\RegexInjection::class, ['app/Http/Controllers/SearchController.php' => $bad]))->toBe([
        ['medium', 'app/Http/Controllers/SearchController.php', 4],
        ['medium', 'app/Http/Controllers/SearchController.php', 6],
        ['medium', 'app/Http/Controllers/SearchController.php', 7],
    ]);
});

it('accepts quoted input, fixed patterns, request data as the subject and untainted variables', function () {
    $good = "<?php\nclass SearchController {\n    public function index(Request \$request, string \$pattern) {\n"
        ."        preg_match('/'.preg_quote(\$request->input('q'), '/').'/', \$text);\n"
        ."        \$q = preg_quote(\$request->query('q'), '/');\n"
        ."        preg_match(\"/{\$q}/\", \$text);\n"
        ."        \$r = \$request->query('r');\n"
        ."        preg_match('/\\\$r/', \$text);\n"
        ."        preg_match('/^\\\$\\d+\$/', \$request->input('amount'));\n"
        ."        preg_replace('/\\s+/', ' ', \$request->input('name'));\n"
        ."        preg_match(\$pattern, \$text);\n"
        ."    }\n}\n";
    expect(check(Code\RegexInjection::class, ['app/Http/Controllers/SearchController.php' => $good]))->toBe([]);
});

it('reports password reset without trusted hosts or a fixed root URL', function () {
    $routes = ['routes/auth.php' => "<?php\nRoute::post('forgot-password', [PasswordResetLinkController::class, 'store'])->name('password.email');\n"];
    expect(check(Config\TrustedHosts::class, $routes))->toBe([['low', 'bootstrap/app.php', null]]);

    Route::post('password/email', fn () => 1)->name('password.email');
    expect(check(Config\TrustedHosts::class))->toBe([['low', 'bootstrap/app.php', null]]);
});

it('accepts trustHosts(), the TrustHosts middleware, a forced root URL, a custom reset URL, or no password reset', function () {
    $routes = ['routes/auth.php' => "<?php\nRoute::post('forgot-password', fn () => 1)->name('password.email');\n"];
    $fixes = [
        'bootstrap/app.php' => "<?php\n->withMiddleware(function (Middleware \$middleware) { \$middleware->trustHosts(); })\n",
        'app/Http/Kernel.php' => "<?php\nprotected \$middleware = [\n    \\App\\Http\\Middleware\\TrustHosts::class,\n];\n",
        'app/Providers/AppServiceProvider.php' => "<?php\nURL::forceRootUrl(config('app.url'));\n",
        'app/Providers/AuthServiceProvider.php' => "<?php\nResetPassword::createUrlUsing(fn (\$u, string \$t) => config('app.url').'/reset/'.\$t);\n",
    ];
    foreach ($fixes as $path => $text) {
        expect(check(Config\TrustedHosts::class, [...$routes, $path => $text]))->toBe([], $path);
    }

    $commented = ['app/Http/Kernel.php' => "<?php\nprotected \$middleware = [\n    // \\App\\Http\\Middleware\\TrustHosts::class,\n];\n"];
    expect(severities(check(Config\TrustedHosts::class, [...$routes, ...$commented])))->toBe(['low']);

    expect(check(Config\TrustedHosts::class, ['routes/web.php' => "<?php\nRoute::get('/', fn () => 1);\nAuth::routes(['reset' => false]);\n"]))->toBe([]);
});

it('raises trusted-hosts to medium in strict mode', function () {
    $list = (new ReflectionClassConstant(Runner::class, 'STRICT_ELEVATED'))->getValue();
    expect($list)->toContain('trusted-hosts');
});

it('reports public/hot only in production', function () {
    $files = ['public/hot' => 'http://localhost:5173', 'public/index.php' => '<?php'];
    expect(check(Config\PublicFiles::class, $files))->toBe([]);

    app()['env'] = 'production';
    expect(check(Config\PublicFiles::class, $files))->toBe([['medium', 'public/hot', null]]);
});

it('explains each new check with its CWE and examples', function () {
    $expected = ['weak-password-rules' => 'CWE-521', 'unsafe-markdown' => 'CWE-79', 'regex-injection' => 'CWE-1333', 'trusted-hosts' => 'CWE-640'];
    foreach ($expected as $name => $cwe) {
        $meta = SecurityStandards::forCheck($name);
        expect($meta['cwe'] ?? null)->toBe($cwe, $name)->and($meta['bad'])->not->toBe('')->and($meta['good'])->not->toBe('');
    }
    expect(SecurityStandards::forCheck('app-key')['bad'])->toContain('app.cipher');
});
