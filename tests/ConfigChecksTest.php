<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Checks\Config;

it('reports APP_DEBUG outside local, as high in production', function () {
    config(['app.debug' => true]);
    app()['env'] = 'production';
    expect(severities(check(Config\DebugMode::class)))->toBe(['high']);
    app()['env'] = 'staging';
    expect(severities(check(Config\DebugMode::class)))->toBe(['medium']);
    app()['env'] = 'local';
    expect(check(Config\DebugMode::class))->toBe([]);
});

it('reports an empty or short APP_KEY and accepts a 32-byte one', function () {
    config(['app.key' => '']);
    expect(severities(check(Config\AppKey::class)))->toBe(['high']);
    config(['app.key' => 'base64:'.base64_encode(str_repeat('a', 16))]);
    expect(severities(check(Config\AppKey::class)))->toBe(['high']);
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);
    expect(check(Config\AppKey::class))->toBe([]);
});

it('reports session cookies that scripts can read, plain HTTP in production and same_site none', function () {
    app()['env'] = 'production';
    config(['session.http_only' => false, 'session.secure' => false, 'session.same_site' => 'none']);
    expect(severities(check(Config\SessionCookies::class)))->toBe(['high', 'high', 'medium']);
    config(['session.http_only' => true, 'session.secure' => true, 'session.same_site' => 'lax']);
    expect(check(Config\SessionCookies::class))->toBe([]);
});

it('reports CORS for every origin or wildcard pattern, high with credentials', function () {
    config(['cors' => ['paths' => ['api/*'], 'allowed_origins' => ['*'], 'supports_credentials' => true]]);
    expect(severities(check(Config\Cors::class)))->toBe(['high']);
    config(['cors' => ['paths' => ['api/*'], 'allowed_origins' => [], 'allowed_origins_patterns' => ['.*'], 'supports_credentials' => true]]);
    expect(severities(check(Config\Cors::class)))->toBe(['high']);
    config(['cors' => ['paths' => ['api/*'], 'allowed_origins' => ['*'], 'supports_credentials' => false]]);
    expect(severities(check(Config\Cors::class)))->toBe(['low']);
    config(['cors' => ['paths' => ['api/*'], 'allowed_origins' => ['https://example.test'], 'supports_credentials' => true]]);
    expect(check(Config\Cors::class))->toBe([]);
});

it('reports secrets, dumps, keys and backups under public/', function () {
    $found = check(Config\PublicFiles::class, [
        'public/.env' => 'X=1',
        'public/dump.sql' => '--',
        'public/server.pem' => 'cert',
        'public/index.php' => '<?php',
    ]);
    expect(array_column($found, 1))->toBe(['public/.env', 'public/dump.sql', 'public/server.pem']);
    expect(check(Config\PublicFiles::class, ['public/index.php' => '<?php']))->toBe([]);
});

it('reports an http APP_URL only in production', function () {
    config(['app.url' => 'http://example.test']);
    app()['env'] = 'production';
    expect(severities(check(Config\HttpsInProduction::class)))->toBe(['medium']);
    app()['env'] = 'local';
    expect(check(Config\HttpsInProduction::class))->toBe('skipped');
});

it('reports debug tools in require, never in require-dev', function () {
    expect(severities(check(Config\DevToolsInProduction::class, ['composer.json' => '{"require":{"barryvdh/laravel-debugbar":"^3","spatie/laravel-ray":"^1"}}'])))->toBe(['medium', 'medium']);
    expect(check(Config\DevToolsInProduction::class, ['composer.json' => '{"require-dev":{"barryvdh/laravel-debugbar":"^3","laravel/pail":"^1"}}']))->toBe([]);
});

it('reports weak auth, cipher, bcrypt, Sanctum expiration and public local disk root', function () {
    $dir = makeApp([]);
    app()['env'] = 'local'; // The bcrypt rule skips the testing environment, which Testbench uses.
    config([
        'app.cipher' => 'RC4',
        'hashing.bcrypt.rounds' => 6,
        'auth.passwords' => ['users' => ['throttle' => 0]],
        'sanctum' => ['expiration' => null],
        'filesystems.disks.local.root' => $dir.'/public/uploads',
    ]);
    $check = app(Config\AuthConfig::class);
    $found = array_map(static fn ($f): string => $f->severity->value, $check->run(new Olgun\SecurityCheck\Context(app())));
    expect($found)->toBe(['high', 'medium', 'medium', 'low', 'high']);

    config([
        'app.cipher' => 'AES-256-CBC',
        'hashing.bcrypt.rounds' => 12,
        'auth.passwords' => ['users' => ['throttle' => 60]],
        'sanctum' => ['expiration' => 1440],
        'filesystems.disks.local.root' => $dir.'/storage/app/private',
    ]);
    expect($check->run(new Olgun\SecurityCheck\Context(app())))->toBe([]);
});

it('skips the bcrypt rounds rule in the testing environment only', function () {
    makeApp([]);
    config(['hashing.bcrypt.rounds' => 4]);
    $rounds = static fn (): array => array_values(array_filter(
        app(Config\AuthConfig::class)->run(new Olgun\SecurityCheck\Context(app())),
        static fn ($f): bool => str_contains($f->message, 'bcrypt.rounds'),
    ));

    app()['env'] = 'testing';
    expect($rounds())->toBe([]);
    foreach (['local', 'production'] as $env) {
        app()['env'] = $env;
        expect(array_map(static fn ($f): string => $f->severity->value, $rounds()))->toBe(['medium'], $env);
    }
});

it('reports unsafe CSP directives and missing security headers in production', function () {
    app()['env'] = 'production';
    expect(severities(check(Config\SecurityHeaders::class, ['bootstrap/app.php' => '<?php'])))->toBe(['low']);

    $unsafe = "<?php\n\$response->headers->set('Content-Security-Policy', \"default-src *; script-src 'self' 'unsafe-eval'\");\n";
    expect(severities(check(Config\SecurityHeaders::class, ['app/Http/Middleware/Headers.php' => $unsafe])))->toBe(['medium', 'medium']);

    $safe = "<?php\n\$response->headers->set('Content-Security-Policy', \"default-src 'self'; script-src 'self'\");\n";
    expect(check(Config\SecurityHeaders::class, ['app/Http/Middleware/Headers.php' => $safe]))->toBe([]);
});

it('reports wildcard trusted proxies and accepts explicit CIDR lists or non-spoofable header masks', function () {
    expect(severities(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(at: '*');\n"])))->toBe(['low']);
    expect(severities(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(at: '*', headers: Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_PROTO);\n"])))->toBe(['low']);
    expect(severities(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(at: '*', headers: Request::HEADER_FORWARDED);\n"])))->toBe(['low']);
    expect(severities(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(at: '*', headers: -1);\n"])))->toBe(['low']);
    expect(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(at: ['10.0.0.0/8']);\n"]))->toBe([]);
    expect(check(Config\TrustedProxies::class, ['bootstrap/app.php' => "<?php\n\$middleware->trustProxies(\n    at: '*',\n    headers: Request::HEADER_X_FORWARDED_PORT | Request::HEADER_X_FORWARDED_PROTO,\n);\n"]))->toBe([]);
});

it('reports sensitive and general cookies excluded from EncryptCookies while skipping starter-kit UI cookies', function () {
    $app = "<?php\n\$middleware->encryptCookies(except: ['auth_token', 'custom_pref', 'appearance', 'sidebar_state', 'theme']);\n";
    expect(severities(check(Config\CookieEncryptionBypass::class, ['bootstrap/app.php' => $app])))->toBe(['high', 'low']);
    expect(check(Config\CookieEncryptionBypass::class, ['bootstrap/app.php' => "<?php\n// clean\n"]))->toBe([]);
});

it('reports CSP script-src unsafe-inline without nonce/hash', function () {
    $bad = "<?php\n\$r->headers->set('Content-Security-Policy', \"script-src 'self' 'unsafe-inline'\");\n";
    $good = "<?php\n\$r->headers->set('Content-Security-Policy', \"script-src 'self' 'nonce-abc123' 'unsafe-inline'\");\n";
    expect(severities(check(Config\SecurityHeaders::class, ['app/Http/Middleware/H.php' => $bad])))->toBe(['medium']);
    expect(check(Config\SecurityHeaders::class, ['app/Http/Middleware/H.php' => $good]))->toBe([]);
});

it('reports GraphQL missing depth/complexity limits, introspection and production GraphiQL', function () {
    app()['env'] = 'production';
    config()->set('lighthouse.security', ['max_query_depth' => 0, 'max_query_complexity' => 0, 'disable_introspection' => 0]);
    expect(severities(check(Config\GraphqlSecurity::class)))->toBe(['medium', 'medium', 'medium']);

    config()->set('lighthouse.security', ['max_query_depth' => 12, 'max_query_complexity' => 200, 'disable_introspection' => 1]);
    expect(check(Config\GraphqlSecurity::class))->toBe([]);
});

it('reports wildcard Sanctum stateful domains and wildcard or plain-HTTP OAuth redirect URIs', function () {
    app()['env'] = 'production';
    config()->set('sanctum.stateful', ['*.example.com']);
    config()->set('services.github', ['redirect' => 'http://app.example.com/callback']);
    expect(severities(check(Config\OauthSanctumWildcard::class)))->toBe(['high', 'high']);

    config()->set('sanctum.stateful', ['app.example.com']);
    config()->set('services.github', ['redirect' => 'https://app.example.com/callback']);
    expect(check(Config\OauthSanctumWildcard::class))->toBe([]);
});
