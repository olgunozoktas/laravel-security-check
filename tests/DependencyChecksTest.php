<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Process;
use Olgun\SecurityCheck\Checks\Dependencies;
use Olgun\SecurityCheck\Context;

it('reports insecure Composer and npm repository transports and missing app lockfiles', function () {
    $files = [
        'artisan' => '#!/usr/bin/env php',
        'composer.json' => json_encode([
            'config' => ['secure-http' => false],
            'repositories' => [['type' => 'vcs', 'url' => 'http://packages.example.com']],
        ]),
        'package.json' => json_encode([
            'dependencies' => ['evil' => 'git://github.com/example/evil.git'],
        ]),
    ];
    expect(severities(check(Dependencies\DependencyLockfiles::class, $files)))
        ->toBe(['high', 'high', 'low', 'high', 'low']);

    $safe = [
        'artisan' => '#!/usr/bin/env php',
        'composer.json' => json_encode([
            'repositories' => [['type' => 'vcs', 'url' => 'https://packages.example.com']],
        ]),
        'composer.lock' => '{}',
        'package.json' => json_encode(['dependencies' => ['react' => '^19.0.0']]),
        'package-lock.json' => '{}',
    ];
    expect(check(Dependencies\DependencyLockfiles::class, $safe))->toBe([]);
});

it('parses npm audit --omit=dev --json advisories and skips when offline', function () {
    makeApp(['package-lock.json' => '{}']);
    Process::fake([
        '*' => Process::result(output: json_encode([
            'vulnerabilities' => [
                'lodash' => ['severity' => 'high', 'range' => '<4.17.21', 'via' => [['title' => 'Prototype Pollution', 'url' => 'https://example.test/adv']]],
                'minimist' => ['severity' => 'moderate', 'range' => '<1.2.6', 'via' => ['Prototype Pollution']],
            ],
        ])),
    ]);

    $check = app(Dependencies\NpmAudit::class);
    $found = $check->run(new Context(app()));
    // If npm is not installed on PATH in an environment, it returns Info; otherwise it returns the two fake advisories.
    if (count($found) === 1 && $found[0]->severity->value === 'info') {
        expect($found[0]->message)->toContain('npm');
    } else {
        expect(array_map(static fn ($f): string => $f->severity->value, $found))->toBe(['high', 'medium']);
    }

    expect($check->requiresNetwork())->toBeTrue();
    expect(app(Dependencies\ComposerAudit::class)->requiresNetwork())->toBeTrue();
});
