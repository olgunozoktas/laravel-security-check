<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Olgun\SecurityCheck\CheckRegistry;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\SourceFiles;
use Olgun\SecurityCheck\SourceMasker;

it('exits 1 at or above --fail-on, 0 below it, and 2 for a wrong value', function () {
    makeApp(['app/A.php' => "<?php\n\$k = env('A');\n"]);  // one low finding (env-outside-config)
    config(['app.key' => 'base64:'.base64_encode(random_bytes(32)), 'app.debug' => false]);
    $this->artisan('security:check', ['--only' => 'env-outside-config', '--fail-on' => 'medium'])->assertExitCode(0);
    $this->artisan('security:check', ['--only' => 'env-outside-config', '--fail-on' => 'low'])->assertExitCode(1);
    $this->artisan('security:check', ['--fail-on' => 'severe'])->assertExitCode(2);
    $this->artisan('security:check', ['--format' => 'xml'])->assertExitCode(2);
});

it('answers JSON, SARIF 2.1.0 and GitHub Actions formats with counts and findings', function () {
    makeApp(['app/A.php' => "<?php\n\$k = env('A');\n"]);

    Artisan::call('security:check', ['--only' => 'env-outside-config', '--json' => true]);
    $json = json_decode(Artisan::output(), true);
    expect($json['counts']['low'])->toBe(1)
        ->and($json['findings'][0]['check'])->toBe('env-outside-config')
        ->and($json['files_read'])->toBeGreaterThan(0)
        ->and($json)->toHaveKeys(['suppressed', 'duration_ms']);

    Artisan::call('security:check', ['--only' => 'env-outside-config', '--format' => 'sarif']);
    $sarif = json_decode(Artisan::output(), true);
    expect($sarif['version'])->toBe('2.1.0')
        ->and($sarif['runs'][0]['tool']['driver']['name'])->toBe('laravel-security-check')
        ->and($sarif['runs'][0]['results'][0]['ruleId'])->toBe('env-outside-config')
        ->and($sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'])->toBe('app/A.php')
        ->and($sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region']['startLine'])->toBe(2);

    Artisan::call('security:check', ['--only' => 'env-outside-config', '--format' => 'github']);
    expect(trim(Artisan::output()))->toStartWith('::notice title=env-outside-config,file=app/A.php,line=2::');
});

it('supports --except, --offline, --list, ignore_paths and disabled_checks', function () {
    makeApp([
        'app/A.php' => "<?php\n\$k = env('A');\n",
        'app/Legacy/B.php' => "<?php\n\$k = env('B');\n",
        'composer.lock' => '{}',
        'package-lock.json' => '{}',
    ]);

    $this->artisan('security:check', ['--list' => true])
        ->expectsOutputToContain('dynamic-sql-identifiers')
        ->expectsOutputToContain('react-dangerous-html')
        ->assertExitCode(0);

    // --except excludes specific checks
    Artisan::call('security:check', ['--only' => 'code', '--except' => 'env-outside-config', '--json' => true]);
    $excluded = json_decode(Artisan::output(), true);
    expect($excluded['findings'])->toBe([]);

    // --offline skips network checks cleanly
    Artisan::call('security:check', ['--only' => 'dependencies', '--offline' => true, '--json' => true]);
    $offline = json_decode(Artisan::output(), true);
    expect($offline['skipped'])->toContain('composer-audit', 'npm-audit');

    // config ignore_paths suppresses matching files and counts them
    config(['security-check.ignore_paths' => ['app/Legacy/*']]);
    $report = (new Runner())->run(new Context(app()), ['env-outside-config']);
    expect($report->findings())->toHaveCount(1)
        ->and($report->findings()[0]->file)->toBe('app/A.php')
        ->and($report->suppressed())->toBe(1);

    // config disabled_checks excludes the named check
    config(['security-check.disabled_checks' => ['env-outside-config']]);
    $disabledReport = (new Runner())->run(new Context(app()), ['env-outside-config']);
    expect($disabledReport->checksCount())->toBe(0);
});

it('honours inline security-check:ignore only in real comments, never inside strings', function () {
    $php = "<?php\n"
        ."\$a = env('A'); // security-check:ignore intentional bootstrap read\n"
        ."// security-check:ignore[env-outside-config] next line is intended\n"
        ."\$b = env('B');\n"
        ."// security-check:ignore[raw-sql] wrong check name must not suppress env\n"
        ."\$c = env('C');\n"
        ."\$d = env('D'); \$fake = '// security-check:ignore';\n";

    makeApp(['app/A.php' => $php]);
    $report = (new Runner())->run(new Context(app()), ['env-outside-config']);
    expect(array_map(static fn ($f): ?int => $f->line, $report->findings()))->toBe([6, 7])
        ->and($report->suppressed())->toBe(2);
});

it('masks PHP comments, PHP strings, Blade comments and JS comments without shifting line numbers', function () {
    $php = "<?php\n// env('A')\n\$s = '\$guarded = []';\n\$ok = env('B');\n";
    $masked = SourceMasker::stripPhpCommentsAndStrings($php);
    expect(substr_count($masked, "\n"))->toBe(substr_count($php, "\n"))
        ->and($masked)->not->toContain("env('A')")
        ->and($masked)->not->toContain('$guarded = []')
        ->and($masked)->toContain("env(' ");

    $blade = "{{-- {!! \$a !!}\n{!! \$b !!} --}}\n{!! \$c !!}\n";
    $bladeMasked = SourceMasker::stripBladeComments($blade);
    expect(substr_count($bladeMasked, "\n"))->toBe(substr_count($blade, "\n"))
        ->and($bladeMasked)->not->toContain('$a')
        ->and($bladeMasked)->not->toContain('$b')
        ->and($bladeMasked)->toContain('{!! $c !!}');

    $js = "// eval(bad)\nconst re = /https?:\\/\\//;\nconst url = 'https://example.test'; /* eval(commented) */\nconst html = `<a href=\"https://x.test\">\${val}</a>`;\n";
    $jsMasked = SourceMasker::stripJsComments($js);
    expect(substr_count($jsMasked, "\n"))->toBe(substr_count($js, "\n"))
        ->and($jsMasked)->not->toContain('eval(')
        ->and($jsMasked)->toContain('/https?:\\/\\//')
        ->and($jsMasked)->toContain('https://example.test');
});

it('reports a check that throws as a finding, never as a pass', function () {
    makeApp([]);
    $broken = new class extends Olgun\SecurityCheck\BaseCheck
    {
        public function group(): string { return 'code'; }

        public function run(Context $context): array { throw new RuntimeException('boom'); }
    };
    [$findings] = (new CheckRegistry())->run([$broken], new Context(app()));
    expect($findings)->toHaveCount(1)->and($findings[0]->message)->toContain('The check failed: boom');
});

it('skips files over 1 MB, build output folders and minified JS bundles', function () {
    makeApp([
        'database/data/big.json' => str_repeat('x', SourceFiles::MAX_BYTES + 1),
        'database/seed.php' => '<?php',
        'bootstrap/cache/packages.php' => '<?php',
        'resources/js/vendor.min.js' => 'eval(x)',
        'resources/js/types.d.ts' => 'declare const x: string;',
        'resources/js/bundle.js' => str_repeat('var a=1;', 700),
        'resources/js/app.js' => "const x = 1;\n",
    ]);
    $files = new SourceFiles(app()->basePath());
    expect($files->list(['database'], ['.json', '.php']))->toBe(['database/seed.php'])
        ->and($files->largeCount())->toBe(1)
        ->and($files->list(['bootstrap'], ['.php']))->toBe([])
        ->and($files->list(['resources/js'], ['.js', '.ts'], true))->toBe(['resources/js/app.js']);
});

it('finds every check file on disk, and documents every one in README.md', function () {
    makeApp([]);
    $onDisk = [];
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__.'/../src/Checks', FilesystemIterator::SKIP_DOTS)) as $f) {
        $class = 'Olgun\\SecurityCheck\\Checks\\'.str_replace('/', '\\', substr($f->getPathname(), strlen(__DIR__.'/../src/Checks/'), -4));
        if (class_exists($class) && ! (new ReflectionClass($class))->isAbstract() && is_subclass_of($class, Olgun\SecurityCheck\Check::class)) {
            $onDisk[] = $class;
        }
    }
    $checks = (new CheckRegistry())->all(new Context(app()));
    $found = array_map(static fn ($c): string => $c::class, $checks);
    sort($onDisk);
    sort($found);
    expect($found)->toBe($onDisk)->and(count($found))->toBe(105);

    // Every discovered check has CWE and OWASP Top 10 metadata in SecurityStandards.
    foreach ($checks as $check) {
        $meta = Olgun\SecurityCheck\SecurityStandards::forCheck($check->name());
        expect($meta)->not->toBeNull("Missing SecurityStandards entry for {$check->name()}")
            ->and($meta['cwe'])->toMatch('/^CWE-\d+$/')
            ->and($meta['owasp'])->toMatch('/^A\d{2}:2021-/');
    }

    $readme = (string) file_get_contents(__DIR__.'/../README.md');
    preg_match_all('/^\|\s*`([a-z]+)`\s*\|\s*`([a-z0-9-]+)`\s*\|/m', $readme, $rows, PREG_SET_ORDER);
    $documented = array_map(static fn (array $r): string => $r[1].'/'.$r[2], $rows);
    $actual = array_map(static fn ($c): string => $c->group().'/'.$c->name(), $checks);
    sort($documented);
    sort($actual);
    expect($documented)->toBe($actual);
});
