<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Olgun\SecurityCheck\Baseline;
use Olgun\SecurityCheck\Checks\Code;
use Olgun\SecurityCheck\Checks\Database;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\ResultCache;
use Olgun\SecurityCheck\Runner;

it('tracks 1-hop intra-method request taint across sinks and clears taint on sanitizers', function () {
    $tainted = "<?php\n"
        ."function bad(\$request) {\n"
        ."    \$url = \$request->input('url');\n"
        ."    Http::get(\$url);\n"
        ."    \$next = \$request->query('next');\n"
        ."    return redirect(\$next);\n"
        ."}\n"
        ."function badDb(\$request) {\n"
        ."    \$sort = \$request->input('sort');\n"
        ."    \$rows = Post::orderBy(\$sort)->get();\n"
        ."    \$sql = \$request->input('q');\n"
        ."    DB::select(\"SELECT * FROM users WHERE name = '\$sql'\");\n"
        ."}\n"
        ."function badFs(\$request) {\n"
        ."    \$path = \$request->input('file');\n"
        ."    file_get_contents('/tmp/' . \$path);\n"
        ."    \$cmd = \$request->input('arg');\n"
        ."    exec(\"ls \$cmd\");\n"
        ."    \$tpl = \$request->input('tpl');\n"
        ."    Blade::render(\$tpl);\n"
        ."}\n";

    $sanitized = "<?php\n"
        ."function good(\$request) {\n"
        ."    \$sort = match (\$request->input('sort')) { 'title' => 'title', default => 'created_at' };\n"
        ."    Post::orderBy(\$sort)->get();\n"
        ."    \$dir = \$request->input('dir') === 'asc' ? 'asc' : 'desc';\n"
        ."    \$query->orderByRaw(\"created_at {\$dir} nulls last\");\n"
        ."    \$back = \$request->query('back');\n"
        ."    \$r = is_string(\$back) && preg_match('~^/(?!/)[^\\s\\\\\\\\]*$~', \$back) === 1 ? redirect()->to(\$back) : to_route('home');\n"
        ."    \$file = basename(\$request->input('file'));\n"
        ."    file_get_contents('/tmp/' . \$file);\n"
        ."    \$col = \$request->input('col');\n"
        ."    if (! in_array(\$col, ['name', 'created_at'], true)) abort(400);\n"
        ."    Post::orderBy(\$col)->get();\n"
        ."}\n";

    expect(severities(check(Code\SsrfRequest::class, ['app/C.php' => $tainted])))->toBe(['high']);
    expect(severities(check(Code\OpenRedirect::class, ['app/C.php' => $tainted])))->toBe(['medium']);
    expect(severities(check(Database\DynamicSqlIdentifiers::class, ['app/C.php' => $tainted])))->toBe(['high']);
    expect(severities(check(Code\RawSql::class, ['app/C.php' => $tainted])))->toBe(['high']);
    expect(severities(check(Code\PathTraversal::class, ['app/C.php' => $tainted])))->toBe(['high']);
    expect(severities(check(Code\CommandInjection::class, ['app/C.php' => $tainted])))->toBe(['high']);
    expect(severities(check(Code\CodeExecution::class, ['app/C.php' => $tainted])))->toBe(['high']);

    expect(check(Database\DynamicSqlIdentifiers::class, ['app/C.php' => $sanitized]))->toBe([]);
    expect(check(Code\PathTraversal::class, ['app/C.php' => $sanitized]))->toBe([]);
    expect(check(Code\OpenRedirect::class, ['app/C.php' => $sanitized]))->toBe([]);
    expect(severities(check(Code\RawSql::class, ['app/C.php' => $sanitized])))->toBe(['low']);
});

it('elevates defense-in-depth findings, enables strict-only checks and enforces ignore reasons in --strict mode', function () {
    makeApp([
        'app/Models/Post.php' => "<?php\nclass Post { protected \$guarded = []; }\n",
        'app/Providers/AppServiceProvider.php' => "<?php\nclass AppServiceProvider { public function boot(): void {} }\n",
        'app/A.php' => "<?php\n\$k = env('KEY'); // security-check:ignore\n",
        ...LIVEWIRE,
    ]);

    $normal = (new Runner())->run(new Context(app(), strict: false), ['mass-assignment', 'eloquent-strict-mode', 'livewire-update-throttle', 'env-outside-config']);
    expect($normal->counts()['low'])->toBe(1)
        ->and($normal->counts()['medium'])->toBe(0)
        ->and($normal->skipped())->toContain('eloquent-strict-mode', 'livewire-update-throttle');

    $strict = (new Runner())->run(new Context(app(), strict: true), ['mass-assignment', 'eloquent-strict-mode', 'livewire-update-throttle', 'env-outside-config']);
    $checksFound = array_map(static fn ($f): string => $f->check.':'.$f->severity->value, $strict->findings());
    expect($checksFound)->toContain('mass-assignment:medium')
        ->toContain('inline-ignore-reason:medium')
        ->toContain('eloquent-strict-mode:low')
        ->toContain('livewire-update-throttle:low');
});

it('enforces expiring security-check:ignore-until(YYYY-MM-DD) directives', function () {
    $php = "<?php\n"
        ."\$a = env('A'); // security-check:ignore-until(2026-01-01)[env-outside-config] expired debt\n"
        ."\$b = env('B'); // security-check:ignore-until(2027-06-01)[env-outside-config] active debt\n";
    makeApp(['app/A.php' => $php]);

    $report = (new Runner())->run(new Context(app(), todayOverride: '2026-12-03'), ['env-outside-config']);
    $checks = array_map(static fn ($f): string => $f->check.':'.(string) $f->line, $report->findings());
    expect($checks)->toContain('inline-ignore-expired:2', 'env-outside-config:2')
        ->not->toContain('env-outside-config:3')
        ->and($report->suppressed())->toBe(1);
});

it('generates and applies baseline files, suppressing accepted debt and reporting new regressions and stale entries', function () {
    $dir = makeApp(['app/A.php' => "<?php\n\$a = env('A');\n"]);
    $baselinePath = $dir.'/security-baseline.json';

    $this->artisan('security:check', ['--only' => 'env-outside-config', '--generate-baseline' => 'security-baseline.json'])
        ->assertExitCode(0);
    expect(is_file($baselinePath))->toBeTrue();

    // Unchanged finding (even if shifted to line 4 by blank lines above) is suppressed by baseline!
    file_put_contents($dir.'/app/A.php', "<?php\n\n\n\$a = env('A');\n");
    $this->artisan('security:check', ['--only' => 'env-outside-config', '--baseline' => 'security-baseline.json', '--fail-on' => 'low'])
        ->assertExitCode(0);

    // Adding a NEW finding fails CI while the baselined one stays silent!
    file_put_contents($dir.'/app/A.php', "<?php\n\n\n\$a = env('A');\n\$b = env('NEW_KEY');\n");
    Artisan::call('security:check', ['--only' => 'env-outside-config', '--baseline' => 'security-baseline.json', '--json' => true]);
    $json = json_decode(Artisan::output(), true);
    expect($json['baselined'])->toBe(1)
        ->and($json['findings'])->toHaveCount(1)
        ->and($json['findings'][0]['line'])->toBe(5);

    // Fixing the baselined line reports 1 stale baseline entry!
    file_put_contents($dir.'/app/A.php', "<?php\n\$c = config('app.name');\n");
    $report = (new Runner())->run(new Context(app()), ['env-outside-config'], [], Baseline::load($baselinePath));
    expect($report->findings())->toBe([])
        ->and($report->staleBaseline())->toBe(1);
});

it('reuses per-file ResultCache on unchanged files and invalidates when file content changes', function () {
    $dir = makeApp(['app/A.php' => "<?php\n\$a = env('A');\n"]);
    $cachePath = $dir.'/storage/framework/cache/sc.json';

    $ctx1 = new Context(app());
    $cache1 = new ResultCache($cachePath, $ctx1->cacheFingerprint());
    $r1 = (new Runner())->run($ctx1, ['env-outside-config'], [], null, $cache1);
    expect($r1->findings())->toHaveCount(1)
        ->and(is_file($cachePath))->toBeTrue()
        ->and($cache1->hits())->toBe(0)
        ->and($cache1->misses())->toBe(1);

    // Second run hits cache for unchanged file and returns identical finding without re-scanning.
    $ctx2 = new Context(app());
    $cache2 = new ResultCache($cachePath, $ctx2->cacheFingerprint());
    $r2 = (new Runner())->run($ctx2, ['env-outside-config'], [], null, $cache2);
    expect($r2->findings())->toHaveCount(1)
        ->and($r2->filesRead())->toBe(1)
        ->and($cache2->hits())->toBe(1)
        ->and($cache2->misses())->toBe(0);

    // Switching --strict invalidates the context fingerprint immediately.
    $ctxStrict = new Context(app(), strict: true);
    $cacheStrict = new ResultCache($cachePath, $ctxStrict->cacheFingerprint());
    (new Runner())->run($ctxStrict, ['env-outside-config'], [], null, $cacheStrict);
    expect($cacheStrict->hits())->toBe(0)->and($cacheStrict->misses())->toBe(1);

    // Modifying the file invalidates the entry immediately.
    file_put_contents($dir.'/app/A.php', "<?php\n\$a = config('app.name');\n");
    $ctx3 = new Context(app());
    $cache3 = new ResultCache($cachePath, $ctx3->cacheFingerprint());
    $r3 = (new Runner())->run($ctx3, ['env-outside-config'], [], null, $cache3);
    expect($r3->findings())->toBe([])
        ->and($cache3->hits())->toBe(0)
        ->and($cache3->misses())->toBe(1);
});

it('restricts file scanning cleanly when explicit changed files (--diff/--staged) are supplied', function () {
    makeApp([
        'app/Changed.php' => "<?php\n\$a = env('A');\n",
        'app/Untouched.php' => "<?php\n\$b = env('B');\n",
    ]);
    Illuminate\Support\Facades\Route::get('teams/{team}/invoices/{invoice}', fn () => 1);

    $report = (new Runner())->run(
        new Context(app(), onlyFiles: ['app/Changed.php']),
        ['env-outside-config', 'scoped-route-bindings'],
    );
    expect($report->findings())->toHaveCount(1)
        ->and($report->findings()[0]->file)->toBe('app/Changed.php')
        ->and($report->skipped())->toContain('scoped-route-bindings');
});

it('enriches SARIF, JSON, Markdown and JUnit outputs with CWE/OWASP metadata and supports --explain and --profile', function () {
    makeApp(['app/Http/C.php' => "<?php\nDB::select(\"SELECT * FROM users WHERE email = '\" . \$request->input('e') . \"'\");\n"]);

    $report = (new Runner())->run(new Context(app()), ['raw-sql']);

    $sarif = json_decode($report->sarif(), true);
    $rule = $sarif['runs'][0]['tool']['driver']['rules'][0];
    expect($rule['id'])->toBe('raw-sql')
        ->and($rule['helpUri'])->toBe('https://cwe.mitre.org/data/definitions/89.html')
        ->and($rule['properties']['tags'])->toContain('external/cwe/cwe-89', 'OWASP-A03:2021')
        ->and($rule['properties']['security-severity'])->toBe('8.5');

    $json = json_decode($report->json(), true);
    expect($json['findings'][0]['cwe'])->toBe('CWE-89')
        ->and($json['findings'][0]['owasp'])->toBe('A03:2021-Injection')
        ->and($json['cache'])->toBe(['hits' => 0, 'misses' => 0]);

    $md = $report->markdown();
    expect($md)->toContain('## Laravel Security Check', '| Severity | Check | CWE | Location | Details |', '[CWE-89](https://cwe.mitre.org/data/definitions/89.html)');

    $junit = $report->junit();
    expect($junit)->toContain('<testsuite name="laravel-security-check"', 'classname="raw-sql"', 'HIGH (CWE-89)');

    expect($report->timings())->toHaveKey('raw-sql')
        ->and($report->profileText())->toContain('Profile:', 'raw-sql');

    expect(Artisan::call('security:check', ['--explain' => 'raw-sql']))->toBe(0);
    expect(Artisan::output())->toContain('CWE-89', 'A03:2021-Injection', 'Vulnerable example:', 'Safe fix:');

    $this->artisan('security:check', ['--explain' => 'does-not-exist'])
        ->assertExitCode(2);

    expect(Artisan::call('security:check', ['--only' => 'raw-sql', '--format' => 'markdown', '--profile' => true]))->toBe(1);
    expect(Artisan::output())->toContain('## Laravel Security Check', 'Profile:', 'raw-sql');
});
