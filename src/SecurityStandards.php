<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck;

/**
 * Single source of truth mapping every check name to its CWE identifier, OWASP Top 10 (2021) category, and
 * vulnerable/fixed code examples used by SARIF 2.1.0, JSON output, Markdown reports, and `--explain=<check>`.
 */
final class SecurityStandards
{
    /** @var array<string, array{cwe: string, owasp: string, bad: string, good: string}> */
    private const MAP = [
        // Alpine
        'blade-in-alpine-expression' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '<div x-data="{ name: \'{{ $name }}\' }">', 'good' => '<div x-data="{ name: @js($name) }">'],
        'persisted-secret' => ['cwe' => 'CWE-922', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'token: $persist(\'\')', 'good' => 'Keep secrets in HttpOnly session cookies, never $persist()'],
        'url-binding' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '<a :href="userUrl">', 'good' => '<a :href="safeUrl(userUrl)">'],
        'x-html' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '<div x-html="bio">', 'good' => '<div x-text="bio"> (or DOMPurify.sanitize(bio))'],

        // Code
        'broadcast-channels' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "Broadcast::channel('orders.{id}', fn () => true);", 'good' => "Broadcast::channel('orders.{id}', fn (User \$u, Order \$o) => \$o->user_id === \$u->id);"],
        'client-file-name' => ['cwe' => 'CWE-22', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "\$file->storeAs('uploads', \$file->getClientOriginalName());", 'good' => "\$file->store('uploads', 'private'); // generates safe random name"],
        'code-execution' => ['cwe' => 'CWE-94', 'owasp' => 'A03:2021-Injection', 'bad' => "eval(\$request->input('expr'));", 'good' => 'Replace dynamic evaluation with explicit match()/switch() dispatch.'],
        'command-injection' => ['cwe' => 'CWE-78', 'owasp' => 'A03:2021-Injection', 'bad' => "exec('convert ' . \$request->input('file'));", 'good' => "Process::run(['convert', \$safePath]);"],
        'csrf-exceptions' => ['cwe' => 'CWE-352', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "\$middleware->preventRequestForgery(except: ['*']); // or validateCsrfTokens(except: ['*'])", 'good' => "\$middleware->preventRequestForgery(except: ['webhooks/stripe']);"],
        'debug-leftovers' => ['cwe' => 'CWE-489', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => 'dd($user->toArray());', 'good' => 'Remove dd()/dump()/ray()/phpinfo() before committing.'],
        'env-auth-bypass' => ['cwe' => 'CWE-489', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "if (config('app.env') !== 'production') return true;", 'good' => 'Enforce auth and webhook verification in every environment.'],
        'env-outside-config' => ['cwe' => 'CWE-1188', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "\$secret = env('STRIPE_SECRET');", 'good' => "\$secret = config('services.stripe.secret');"],
        'filament-admin-access' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'class User extends Authenticatable {} // no FilamentUser', 'good' => 'class User extends Authenticatable implements FilamentUser { public function canAccessPanel(Panel $p): bool { return $this->is_admin; } }'],
        'forms-without-csrf' => ['cwe' => 'CWE-352', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => '<form method="POST" action="/profile">', 'good' => '<form method="POST" action="/profile">@csrf'],
        'horizon-telescope-auth' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'Horizon::auth(fn () => true);', 'good' => "Horizon::auth(fn (\$req) => in_array(\$req->user()?->email, config('app.admins'), true));"],
        'insecure-tls' => ['cwe' => 'CWE-295', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => 'Http::withoutVerifying()->get($url);', 'good' => 'Http::get($url); // keep TLS certificate verification enabled'],
        'login-throttle' => ['cwe' => 'CWE-307', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "Route::post('/login', [AuthController::class, 'login']);", 'good' => "Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:5,1');"],
        'mass-assignment' => ['cwe' => 'CWE-915', 'owasp' => 'A04:2021-Insecure Design', 'bad' => 'User::create($request->all());', 'good' => 'User::create($request->validated());'],
        'non-expiring-signed-url' => ['cwe' => 'CWE-613', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "URL::signedRoute('magic.login', ['user' => \$u]);", 'good' => "URL::temporarySignedRoute('magic.login', now()->addMinutes(15), ['user' => \$u]);"],
        'octane-state-leak' => ['cwe' => 'CWE-362', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "\$this->app->singleton(Svc::class, fn (\$app) => new Svc(\$app['request']));", 'good' => "\$this->app->scoped(Svc::class, fn (\$app) => new Svc(\$app['request']));"],
        'open-redirect' => ['cwe' => 'CWE-601', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "return redirect(\$request->input('next'));", 'good' => "return redirect()->intended(route('dashboard'));"],
        'path-traversal' => ['cwe' => 'CWE-22', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "return response()->download(storage_path(\$request->input('file')));", 'good' => "return Storage::disk('private')->download(basename(\$file));"],
        'raw-sql' => ['cwe' => 'CWE-89', 'owasp' => 'A03:2021-Injection', 'bad' => 'DB::select("SELECT * FROM users WHERE email = \'$email\'");', 'good' => "DB::select('SELECT * FROM users WHERE email = ?', [\$email]);"],
        'regex-injection' => ['cwe' => 'CWE-1333', 'owasp' => 'A03:2021-Injection', 'bad' => "preg_match('/'.\$request->input('q').'/', \$text);", 'good' => "preg_match('/'.preg_quote(\$request->input('q'), '/').'/', \$text); // or str_contains()"],
        'secrets-in-code' => ['cwe' => 'CWE-798', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => "\$key = 'sk_live_...';", 'good' => "\$key = config('services.stripe.secret');"],
        'sensitive-data-in-logs' => ['cwe' => 'CWE-532', 'owasp' => 'A09:2021-Security Logging and Monitoring Failures', 'bad' => "Log::info('Login', \$request->all());", 'good' => "Log::info('Login', \$request->only('email')); // use Context::addHidden() for secrets"],
        'sensitive-endpoint-throttle' => ['cwe' => 'CWE-307', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "Route::post('/forgot-password', ...);", 'good' => "Route::post('/forgot-password', ...)->middleware('throttle:6,1');"],
        'session-fixation' => ['cwe' => 'CWE-384', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => 'Auth::logout(); return redirect(\'/\');', 'good' => 'Auth::logout(); $request->session()->invalidate(); $request->session()->regenerateToken();'],
        'ssrf-request' => ['cwe' => 'CWE-918', 'owasp' => 'A10:2021-Server-Side Request Forgery', 'bad' => "Http::get(\$request->input('webhook_url'));", 'good' => 'Allow-list HTTPS hosts and block private/loopback/link-local IPs before calling Http::get().'],
        'svg-upload-allowed' => ['cwe' => 'CWE-434', 'owasp' => 'A03:2021-Injection', 'bad' => "['avatar' => 'mimes:png,jpg,svg']", 'good' => "['avatar' => 'mimes:png,jpg,webp,avif']"],
        'unencrypted-sensitive-job' => ['cwe' => 'CWE-312', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'class SyncSecret implements ShouldQueue { public string $apiToken; }', 'good' => 'class SyncSecret implements ShouldQueue, ShouldBeEncrypted { public string $apiToken; }'],
        'unescaped-blade' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '{!! $comment->body !!}', 'good' => '{{ $comment->body }}'],
        'missing-authorization' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'public function update(UpdatePostRequest $request, Post $post) { $post->update($request->validated()); }', 'good' => "public function update(UpdatePostRequest \$request, Post \$post) { \$this->authorize('update', \$post); \$post->update(\$request->validated()); }"],
        'unprotected-routes' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "Route::post('/admin/users/delete', ...);", 'good' => "Route::post('/admin/users/delete', ...)->middleware(['auth', 'can:manage-users']);"],
        'unsafe-deserialization' => ['cwe' => 'CWE-502', 'owasp' => 'A08:2021-Software and Data Integrity Failures', 'bad' => 'unserialize($payload);', 'good' => "json_decode(\$payload, true) or unserialize(\$payload, ['allowed_classes' => false]);"],
        'unsafe-markdown' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '{!! Str::markdown($post->body) !!}', 'good' => "{!! Str::markdown(\$post->body, ['html_input' => 'strip', 'allow_unsafe_links' => false]) !!}"],
        'unscoped-cache-key' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "Cache::remember('profile', 60, fn () => auth()->user()->load('keys'));", 'good' => "Cache::remember('profile:' . auth()->id(), 60, fn () => auth()->user()->load('keys'));"],
        'unvalidated-uploads' => ['cwe' => 'CWE-434', 'owasp' => 'A04:2021-Insecure Design', 'bad' => "\$request->file('doc')->store('docs');", 'good' => "\$request->validate(['doc' => ['required', File::types(['pdf', 'png'])->max(5120)]]);"],
        'variable-overwrite' => ['cwe' => 'CWE-621', 'owasp' => 'A03:2021-Injection', 'bad' => 'extract($request->all()); parse_str($qs);', 'good' => 'Access keys explicitly or pass EXTR_SKIP / parse_str($qs, $out).'],
        'weak-authorization' => ['cwe' => 'CWE-863', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'Gate::before(fn () => true);', 'good' => 'Gate::before(fn (User $u) => $u->isSuperAdmin() ? true : null);'],
        'weak-cryptography' => ['cwe' => 'CWE-327', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => '$token = md5(uniqid()); if ($sig === $expected)', 'good' => '$token = bin2hex(random_bytes(32)); if (hash_equals($expected, $sig))'],
        'weak-password-rules' => ['cwe' => 'CWE-521', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "'password' => ['required', 'confirmed', 'min:6'],", 'good' => "'password' => ['required', 'confirmed', Password::min(12)->uncompromised()],"],
        'webhook-signature' => ['cwe' => 'CWE-345', 'owasp' => 'A08:2021-Software and Data Integrity Failures', 'bad' => "Route::post('/webhooks/stripe', StripeWebhookController::class); // no HMAC check", 'good' => 'Verify provider signature via hash_equals()/SDK constructEvent() middleware before handling.'],
        'xxe-injection' => ['cwe' => 'CWE-611', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => '$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);', 'good' => '$dom->loadXML($xml, LIBXML_NONET);'],
        'zip-slip' => ['cwe' => 'CWE-22', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => '$zip->extractTo($dest);', 'good' => 'Validate every $zip->getNameIndex($i) stays inside realpath($dest) with no ".." before extracting.'],

        // Config
        'app-key' => ['cwe' => 'CWE-321', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'APP_KEY empty, or not the key length of app.cipher (16 bytes for AES-128, 32 for AES-256)', 'good' => 'Run php artisan key:generate (32-byte random key).'],
        'auth-config' => ['cwe' => 'CWE-916', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => "'rounds' => 4, 'expiration' => null", 'good' => "'rounds' => 12, 'expiration' => 60, 'cipher' => 'AES-256-GCM'"],
        'cookie-encryption-bypass' => ['cwe' => 'CWE-315', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => "\$middleware->encryptCookies(except: ['auth_token']);", 'good' => 'Only exclude non-sensitive UI cookies (such as appearance or sidebar_state).'],
        'cors' => ['cwe' => 'CWE-942', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'allowed_origins' => ['*'], 'supports_credentials' => true", 'good' => "'allowed_origins' => ['https://app.example.com'], 'supports_credentials' => true"],
        'debug-mode' => ['cwe' => 'CWE-215', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => 'APP_ENV=production APP_DEBUG=true', 'good' => 'APP_ENV=production APP_DEBUG=false'],
        'dev-tools-in-production' => ['cwe' => 'CWE-489', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => '"require": { "barryvdh/laravel-debugbar": "^3.0" }', 'good' => '"require-dev": { "barryvdh/laravel-debugbar": "^3.0" }'],
        'graphql-security' => ['cwe' => 'CWE-400', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'max_query_depth' => 0, 'disable_introspection' => false", 'good' => "'max_query_depth' => 12, 'max_query_complexity' => 200, 'disable_introspection' => true"],
        'https-in-production' => ['cwe' => 'CWE-319', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'APP_URL=http://example.com', 'good' => 'APP_URL=https://example.com'],
        'oauth-sanctum-wildcard' => ['cwe' => 'CWE-601', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => "'stateful' => ['*.example.com']", 'good' => "'stateful' => ['app.example.com']"],
        'public-files' => ['cwe' => 'CWE-538', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => 'public/.env or public/backup.sql', 'good' => 'Remove sensitive files from public/ and keep secrets outside webroot.'],
        'security-headers' => ['cwe' => 'CWE-693', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "Content-Security-Policy: script-src 'self' 'unsafe-inline' 'unsafe-eval'", 'good' => "Content-Security-Policy: script-src 'self' 'nonce-{random}'; X-Content-Type-Options: nosniff"],
        'session-cookies' => ['cwe' => 'CWE-614', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'http_only' => false, 'secure' => false, 'same_site' => 'none'", 'good' => "'http_only' => true, 'secure' => true, 'same_site' => 'lax'"],
        'trusted-hosts' => ['cwe' => 'CWE-640', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => 'Password reset routes, and no trustHosts() / URL::forceRootUrl() (the reset link uses the Host header)', 'good' => '->withMiddleware(fn (Middleware $m) => $m->trustHosts()) // in bootstrap/app.php'],
        'trusted-proxies' => ['cwe' => 'CWE-348', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "\$middleware->trustProxies(at: '*');", 'good' => "\$middleware->trustProxies(at: ['10.0.0.0/8']);"],

        // Database
        'atomic-balance-mutation' => ['cwe' => 'CWE-362', 'owasp' => 'A04:2021-Insecure Design', 'bad' => '$wallet->balance -= $amount; $wallet->save();', 'good' => 'DB::transaction(fn () => Wallet::whereKey($id)->lockForUpdate()->first()->decrement(\'balance\', $amount));'],
        'backup-storage-security' => ['cwe' => 'CWE-200', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'disks' => ['public'], 'password' => null", 'good' => "'disks' => ['s3-private'], 'password' => env('BACKUP_ARCHIVE_PASSWORD')"],
        'cli-db-password-exposure' => ['cwe' => 'CWE-214', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'exec("mysqldump -u root -p$pass db");', 'good' => "Process::env(['MYSQL_PWD' => \$pass])->run(['mysqldump', '-u', 'backup', 'db']);"],
        'database-config-hardening' => ['cwe' => 'CWE-16', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'strict' => false, PDO::ATTR_EMULATE_PREPARES => true", 'good' => "'strict' => true, PDO::ATTR_EMULATE_PREPARES => false, TLS enabled"],
        'destructive-migrations' => ['cwe' => 'CWE-798', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => "['password' => 'admin123']", 'good' => "['password' => Hash::make(Str::random(32))]"],
        'dynamic-sql-identifiers' => ['cwe' => 'CWE-89', 'owasp' => 'A03:2021-Injection', 'bad' => "Post::orderBy(\$request->input('sort'))->get();", 'good' => "\$col = match (\$request->input('sort')) { 'date' => 'created_at', default => 'id' }; Post::orderBy(\$col)->get();"],
        'eloquent-strict-mode' => ['cwe' => 'CWE-915', 'owasp' => 'A04:2021-Insecure Design', 'bad' => '// AppServiceProvider::boot() empty', 'good' => 'Model::shouldBeStrict(! app()->isProduction()); Relation::enforceMorphMap([...]);'],
        'multi-tenancy-bypass' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "DB::table('invoices')->where('status', 'open')->get();", 'good' => "Invoice::where('status', 'open')->get(); // or ->where('tenant_id', tenant('id'))"],
        'scoped-route-bindings' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "Route::get('/teams/{team}/posts/{post}', ...);", 'good' => "Route::get('/teams/{team}/posts/{post}', ...)->scopeBindings();"],
        'sensitive-columns-exposure' => ['cwe' => 'CWE-915', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "protected \$fillable = ['name', 'is_admin', 'balance'];", 'good' => "protected \$fillable = ['name']; // assign privileged fields explicitly"],
        'unsafe-db-operations' => ['cwe' => 'CWE-89', 'owasp' => 'A03:2021-Injection', 'bad' => 'Order::withoutGlobalScopes()->get();', 'good' => 'Avoid withoutGlobalScopes() / disableForeignKeyConstraints() / DB::unprepared() in app code.'],

        // Dependencies
        'composer-audit' => ['cwe' => 'CWE-1104', 'owasp' => 'A06:2021-Vulnerable and Outdated Components', 'bad' => 'composer.lock contains packages with published CVEs', 'good' => 'Run composer update <package> to a patched release.'],
        'dependency-lockfiles' => ['cwe' => 'CWE-829', 'owasp' => 'A06:2021-Vulnerable and Outdated Components', 'bad' => '"secure-http": false, "url": "http://..."', 'good' => 'Use https:// repositories and commit composer.lock / package-lock.json.'],
        'npm-audit' => ['cwe' => 'CWE-1104', 'owasp' => 'A06:2021-Vulnerable and Outdated Components', 'bad' => 'package-lock.json (or pnpm-lock.yaml, yarn.lock, bun.lock) contains production JS packages with advisories', 'good' => 'Upgrade the affected package (npm audit fix, pnpm update, yarn up, bun update).'],

        // Frontend
        'client-storage-secrets' => ['cwe' => 'CWE-922', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => "localStorage.setItem('access_token', token);", 'good' => 'Store session auth in HttpOnly, Secure, SameSite cookies set by Laravel.'],
        'dom-xss-sinks' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => 'el.innerHTML = userBio;', 'good' => 'el.textContent = userBio; // or DOMPurify.sanitize(userBio)'],
        'fetch-credentials-untrusted' => ['cwe' => 'CWE-352', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "fetch(params.get('api'), { credentials: 'include' });", 'good' => 'Only send credentials to fixed same-origin or allow-listed API URLs.'],
        'frontend-env-leak' => ['cwe' => 'CWE-200', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'const secret = import.meta.env.VITE_STRIPE_SECRET;', 'good' => 'Keep secrets server-side (STRIPE_SECRET) without VITE_/NEXT_PUBLIC_ prefixes.'],
        'inertia-shared-props-leak' => ['cwe' => 'CWE-200', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "'user' => fn () => \$request->user()", 'good' => "'user' => fn () => \$request->user()?->only('id', 'name', 'email')"],
        'insecure-iframe' => ['cwe' => 'CWE-1021', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => '<iframe src={url} sandbox="allow-scripts allow-same-origin" />', 'good' => '<iframe src={url} sandbox="allow-scripts" />'],
        'js-dynamic-code-execution' => ['cwe' => 'CWE-95', 'owasp' => 'A03:2021-Injection', 'bad' => 'eval(expr); setTimeout("run(" + id + ")", 100);', 'good' => 'JSON.parse(data); setTimeout(() => run(id), 100);'],
        'js-open-redirect' => ['cwe' => 'CWE-601', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "window.location.href = params.get('next');", 'good' => 'Validate that target starts with "/" and not "//" before redirecting.'],
        'js-prototype-pollution' => ['cwe' => 'CWE-1321', 'owasp' => 'A03:2021-Injection', 'bad' => '_.merge(config, JSON.parse(input));', 'good' => 'Validate parsed JSON with a schema or reject __proto__/constructor/prototype keys.'],
        'js-weak-random' => ['cwe' => 'CWE-338', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'const csrfToken = Math.random().toString(36);', 'good' => 'const csrfToken = crypto.randomUUID();'],
        'jwt-decode-without-verify' => ['cwe' => 'CWE-347', 'owasp' => 'A07:2021-Identification and Authentication Failures', 'bad' => 'const user = jwt.decode(token); if (user.admin) ...', 'good' => 'Verify JWT signatures server-side with jwt.verify() before trusting claims.'],
        'post-message-origin' => ['cwe' => 'CWE-346', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "window.addEventListener('message', (e) => apply(e.data));", 'good' => "window.addEventListener('message', (e) => { if (e.origin !== expectedOrigin) return; apply(e.data); });"],
        'react-dangerous-html' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '<div dangerouslySetInnerHTML={{ __html: html }} />', 'good' => '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />'],
        'store-persist-secrets' => ['cwe' => 'CWE-922', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => 'persist((set) => ({ accessToken: "" }), { name: "auth" })', 'good' => 'Exclude tokens/secrets via partialize and keep auth in HttpOnly cookies.'],
        'subresource-integrity' => ['cwe' => 'CWE-353', 'owasp' => 'A08:2021-Software and Data Integrity Failures', 'bad' => '<script src="https://cdn.example.com/lib.js"></script>', 'good' => '<script src="https://cdn.example.com/lib.js" integrity="sha384-..." crossorigin="anonymous"></script>'],
        'unsafe-target-blank' => ['cwe' => 'CWE-1022', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => '<a href="https://external.example" target="_blank">', 'good' => '<a href="https://external.example" target="_blank" rel="noopener noreferrer">'],
        'vite-source-maps' => ['cwe' => 'CWE-540', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => 'build: { sourcemap: true }', 'good' => "build: { sourcemap: 'hidden' } // or false"],
        'vue-dangerous-html' => ['cwe' => 'CWE-79', 'owasp' => 'A03:2021-Injection', 'bad' => '<div v-html="comment" />', 'good' => '<div v-html="DOMPurify.sanitize(comment)" />'],

        // Livewire
        'computed-cache-without-key' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => '#[Computed(cache: true)]', 'good' => "#[Computed(cache: true, key: 'orders-' . auth()->id())]"],
        'event-listener-auth' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => '#[On("delete-post")] public function delete(int $id) { Post::destroy($id); }', 'good' => '#[On("delete-post")] public function delete(int $id) { $p = Post::findOrFail($id); $this->authorize(\'delete\', $p); $p->delete(); }'],
        'file-upload-config' => ['cwe' => 'CWE-434', 'owasp' => 'A04:2021-Insecure Design', 'bad' => "'temporary_file_upload' => ['rules' => null, 'middleware' => []]", 'good' => "'temporary_file_upload' => ['rules' => ['required', 'file', 'max:12288'], 'middleware' => 'throttle:60,1']"],
        'identity-public-property' => ['cwe' => 'CWE-200', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'public string $apiKey = "";', 'good' => 'Keep secrets protected or load them server-side inside actions.'],
        'lazy-mount-secrets' => ['cwe' => 'CWE-200', 'owasp' => 'A02:2021-Cryptographic Failures', 'bad' => '<livewire:billing lazy :token="$secret" />', 'good' => '<livewire:billing lazy :account-id="$account->id" />'],
        'livewire-update-throttle' => ['cwe' => 'CWE-770', 'owasp' => 'A04:2021-Insecure Design', 'bad' => 'Livewire::setUpdateRoute(fn ($h) => Route::post(\'/livewire/update\', $h));', 'good' => 'Attach throttle middleware to Livewire::setUpdateRoute().'],
        'middleware-not-repeated' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => "Route::get('/admin', AdminPage::class)->middleware('role:admin');", 'good' => 'Add role/permission middleware to Livewire::addPersistentMiddleware() and authorize inside actions.'],
        'model-on-public-property' => ['cwe' => 'CWE-200', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'public User $user;', 'good' => '#[Locked] public int $userId; // load in #[Computed]'],
        'payload-limits' => ['cwe' => 'CWE-400', 'owasp' => 'A05:2021-Security Misconfiguration', 'bad' => "'payload' => ['max_size' => 1024 * 1024]", 'good' => "Specify all keys: max_size, max_nesting_depth, max_calls, max_components."],
        'public-page-props' => ['cwe' => 'CWE-200', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'public array $pageProps = [];', 'good' => 'private array $pageProps = []; // pass explicitly in render()'],
        'unauthorized-mutator' => ['cwe' => 'CWE-862', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => 'public function delete(int $id) { Post::findOrFail($id)->delete(); }', 'good' => 'public function delete(int $id) { $p = Post::findOrFail($id); $this->authorize(\'delete\', $p); $p->delete(); }'],
        'untyped-public-property' => ['cwe' => 'CWE-20', 'owasp' => 'A03:2021-Injection', 'bad' => 'public $name;', 'good' => "public string \$name = '';"],
        'url-writable-identifier' => ['cwe' => 'CWE-639', 'owasp' => 'A01:2021-Broken Access Control', 'bad' => '#[Url] public int $orderId;', 'good' => '#[Url] #[Locked] public int $orderId; // authorize on mount() and actions'],
        'validate-attribute-without-call' => ['cwe' => 'CWE-20', 'owasp' => 'A04:2021-Insecure Design', 'bad' => '#[Validate("required")] public string $title = ""; public function save() { Post::create(...); }', 'good' => 'public function save() { $this->validate(); Post::create(...); }'],

        // Engine hygiene findings
        'inline-ignore-reason' => ['cwe' => 'CWE-710', 'owasp' => 'A04:2021-Insecure Design', 'bad' => '// security-check:ignore[raw-sql]', 'good' => '// security-check:ignore[raw-sql] $col allow-listed by match() above'],
        'inline-ignore-expired' => ['cwe' => 'CWE-710', 'owasp' => 'A04:2021-Insecure Design', 'bad' => '// security-check:ignore-until(2025-01-01)[mass-assignment] legacy', 'good' => 'Fix the finding or renew the deadline after a fresh review.'],
    ];

    /** @return array{cwe: string, owasp: string, bad: string, good: string}|null */
    public static function forCheck(string $checkName): ?array
    {
        return self::MAP[$checkName] ?? null;
    }

    public static function cwe(string $checkName): ?string
    {
        return self::MAP[$checkName]['cwe'] ?? null;
    }

    public static function owasp(string $checkName): ?string
    {
        return self::MAP[$checkName]['owasp'] ?? null;
    }

    public static function cweUrl(string $cwe): string
    {
        $id = preg_replace('/^CWE-/i', '', $cwe);

        return "https://cwe.mitre.org/data/definitions/{$id}.html";
    }

    public static function formatExplain(Check $check): string
    {
        $name = $check->name();
        $summary = $check instanceof BaseCheck ? $check->summary() : '';
        $meta = self::forCheck($name);

        $lines = [
            "Check:   {$name}",
            "Group:   {$check->group()}",
            'Summary: '.($summary !== '' ? $summary : 'Custom application security check.'),
        ];
        if ($meta !== null) {
            $lines[] = "CWE:     {$meta['cwe']} (".self::cweUrl($meta['cwe']).')';
            $lines[] = "OWASP:   {$meta['owasp']}";
            $lines[] = '';
            $lines[] = 'Vulnerable example:';
            $lines[] = '  '.$meta['bad'];
            $lines[] = '';
            $lines[] = 'Safe fix:';
            $lines[] = '  '.$meta['good'];
        }
        $lines[] = '';
        $lines[] = "Inline suppression: // security-check:ignore[{$name}] <reason>";

        return implode("\n", $lines);
    }
}
