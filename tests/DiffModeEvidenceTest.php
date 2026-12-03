<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Olgun\SecurityCheck\Baseline;
use Olgun\SecurityCheck\Checks\Code;
use Olgun\SecurityCheck\Checks\Config;
use Olgun\SecurityCheck\Checks\Database;
use Olgun\SecurityCheck\Checks\Livewire;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Finding;
use Olgun\SecurityCheck\Runner;

/*
 * A --diff / --staged scan reads only the changed files. A check that looks for a protection anywhere in the app must
 * still see the protection in an unchanged file: its absence from the diff is no finding.
 */

/**
 * Runs one check on a fixture app as a diff scan of $changed.
 *
 * @param  class-string<Olgun\SecurityCheck\Check>  $class
 * @param  array<string, string>  $files
 * @param  list<string>  $changed
 * @return list<string> the severities of its findings
 */
function diffSeverities(string $class, array $files, array $changed, bool $strict = false): array
{
    makeApp($files);
    $findings = app($class)->run(new Context(app(), strict: $strict, onlyFiles: $changed));

    return array_map(static fn (Finding $f): string => $f->severity->value, $findings);
}

it('sees the login rate limiter in an unchanged file in a diff scan', function () {
    Route::post('login', fn () => 1);
    $files = [
        'app/Http/Requests/Auth/LoginRequest.php' => "<?php\nclass LoginRequest {\n    public function authenticate() { \$this->ensureIsNotRateLimited(); }\n}\n",
        'routes/web.php' => "<?php\n",
    ];
    expect(diffSeverities(Code\LoginThrottle::class, $files, ['routes/web.php']))->toBe([]);

    unset($files['app/Http/Requests/Auth/LoginRequest.php']);
    expect(diffSeverities(Code\LoginThrottle::class, $files, ['routes/web.php']))->toBe(['medium']);
});

it('sees a security header in an unchanged file, and reports CSP only in the changed files', function () {
    $header = "<?php\nclass Headers {\n    public function handle() { \$r->headers->set('X-Frame-Options', 'DENY'); }\n}\n";
    $badCsp = "<?php\nreturn ['csp' => \"Content-Security-Policy: script-src 'self' 'unsafe-eval'\"];\n";
    $files = ['app/Http/Middleware/Headers.php' => $header, 'config/csp.php' => $badCsp, 'bootstrap/app.php' => "<?php\n"];

    expect(diffSeverities(Config\SecurityHeaders::class, $files, ['bootstrap/app.php'], strict: true))->toBe([]);
    expect(diffSeverities(Config\SecurityHeaders::class, $files, ['config/csp.php'], strict: true))->toBe(['medium']);

    unset($files['app/Http/Middleware/Headers.php'], $files['config/csp.php']);
    expect(diffSeverities(Config\SecurityHeaders::class, $files, ['bootstrap/app.php'], strict: true))->toBe(['low']);
});

it('sees Model::shouldBeStrict() and the morph map in an unchanged provider', function () {
    $files = [
        'app/Providers/AppServiceProvider.php' => "<?php\nModel::shouldBeStrict();\nRelation::enforceMorphMap(['user' => User::class]);\n",
        'app/Providers/EventServiceProvider.php' => "<?php\nclass EventServiceProvider {}\n",
    ];
    expect(diffSeverities(Database\EloquentStrictMode::class, $files, ['app/Providers/EventServiceProvider.php'], strict: true))->toBe([]);
});

it('sees the throttled Livewire update route in an unchanged file', function () {
    $files = [...LIVEWIRE,
        'routes/web.php' => "<?php\nLivewire::setUpdateRoute(fn (\$h) => Route::post('/livewire/update', \$h)->middleware(['web', 'throttle:120,1']));\n",
        'bootstrap/app.php' => "<?php\n",
    ];
    expect(diffSeverities(Livewire\LivewireUpdateThrottle::class, $files, ['bootstrap/app.php'], strict: true))->toBe([]);
});

it('detects tenancy and a Filament panel from unchanged files', function () {
    makeApp(['app/Models/Concerns/BelongsToTenant.php' => "<?php\ntrait BelongsToTenant {}\n", 'app/Http/A.php' => "<?php\n"]);
    $context = new Context(app(), onlyFiles: ['app/Http/A.php']);
    expect(app(Database\MultiTenancyBypass::class)->applies($context))->toBeTrue();

    makeApp(['app/Providers/Filament/AdminPanelProvider.php' => "<?php\nclass AdminPanelProvider {}\n", 'app/Models/User.php' => "<?php\nclass User {}\n"]);
    $context = new Context(app(), onlyFiles: ['app/Models/User.php']);
    expect(app(Code\FilamentAdminAccess::class)->applies($context))->toBeTrue();
});

it('counts a baseline entry as stale in a diff scan only when the scan read its file', function () {
    $bad = "<?php\n\$k = env('A');\n";
    $dir = makeApp(['app/A.php' => $bad, 'app/B.php' => $bad]);
    $baselinePath = "$dir/baseline.json";
    Baseline::write($baselinePath, (new Runner())->run(new Context(app()), ['env-outside-config'])->findings());

    // Both findings are fixed; the diff scan reads only app/A.php, so only its entry is stale.
    file_put_contents("$dir/app/A.php", "<?php\n");
    file_put_contents("$dir/app/B.php", "<?php\n");
    $report = (new Runner())->run(new Context(app(), onlyFiles: ['app/A.php']), ['env-outside-config'], [], Baseline::load($baselinePath));
    expect($report->staleBaseline())->toBe(1);

    $full = (new Runner())->run(new Context(app()), ['env-outside-config'], [], Baseline::load($baselinePath));
    expect($full->staleBaseline())->toBe(2);
});

it('says when a diff scan has 0 changed files', function () {
    $dir = makeApp(['app/A.php' => "<?php\n"]);
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32)), 'app.debug' => false]);
    shell_exec('cd '.escapeshellarg($dir).' && git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -qm init 2>&1');

    $this->artisan('security:check', ['--diff' => 'HEAD', '--only' => 'env-outside-config'])
        ->expectsOutputToContain('0 files changed, so nothing was scanned')
        ->assertExitCode(0);
});
