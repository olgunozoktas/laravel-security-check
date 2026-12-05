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

/**
 * A fake package manager on the PATH: it writes its arguments to `<bin>/<name>.args` and prints a recorded audit answer.
 * Returns the app's base path. The PATH is restored after the test.
 */
function fakeAuditTool(array $files, string $name, string $answer, int $exit = 0): string
{
    $base = makeApp($files);
    $bin = "$base/.fake-bin";
    @mkdir($bin, 0777, true);
    file_put_contents("$bin/$name", "#!/bin/sh\nprintf '%s ' \"\$@\" > \"$bin/$name.args\"\n"
        ."printf '%s %s %s %s %s %s' \"\$YARN_IGNORE_PATH\" \"\$COREPACK_ENABLE_AUTO_PIN\" \"\$COREPACK_ENABLE_STRICT\" \"\$COREPACK_ENABLE_DOWNLOAD_PROMPT\" \"\$COREPACK_ENV_FILE\" \"\$npm_config_manage_package_manager_versions\" > \"$bin/$name.env\"\n"
        ."printf '%s|%s' \"\$npm_config_workspaces\" \"\$NPM_CONFIG_WORKSPACE_DIR\" > \"$bin/$name.root\"\n"
        ."pwd > \"$bin/$name.pwd\"; /bin/ls -A > \"$bin/$name.ls\"; /bin/cat package.json > \"$bin/$name.manifest\"\n"
        ."/bin/cat <<'ANSWER'\n$answer\nANSWER\nexit $exit\n");
    chmod("$bin/$name", 0755);
    // The unsafe values in the parent environment: the check must set its own.
    // The audit folder goes below a cache folder beside the app (a user-only parent), never in the app.
    $cache = "$base-cache";
    @mkdir($cache, 0700);
    test()->beforeApplicationDestroyed(static fn () => removeDir($cache));
    $unsafe = ['PATH' => $bin, 'XDG_CACHE_HOME' => $cache, 'YARN_IGNORE_PATH' => '0', 'COREPACK_ENABLE_AUTO_PIN' => '1', 'COREPACK_ENABLE_STRICT' => '1', 'COREPACK_ENABLE_DOWNLOAD_PROMPT' => '1', 'COREPACK_ENV_FILE' => '.corepack.env', 'npm_config_manage_package_manager_versions' => 'true'];
    if (! str_contains((string) getenv('PATH'), '/.fake-bin')) {
        // Symfony Process reads getenv(), $_SERVER and $_ENV: set and restore all three.
        $saved = array_map(static fn (string $k): array => [getenv($k), $_SERVER[$k] ?? null, $_ENV[$k] ?? null], array_combine(array_keys($unsafe), array_keys($unsafe)));
        test()->beforeApplicationDestroyed(static function () use ($saved): void {
            foreach ($saved as $k => [$env, $server, $envArray]) {
                putenv($env === false ? $k : "$k=$env");
                if ($server === null) {
                    unset($_SERVER[$k]);
                } else {
                    $_SERVER[$k] = $server;
                }
                if ($envArray === null) {
                    unset($_ENV[$k]);
                } else {
                    $_ENV[$k] = $envArray;
                }
            }
        });
    }
    foreach ($unsafe as $k => $v) {
        putenv("$k=$v");
        $_SERVER[$k] = $v;
        $_ENV[$k] = $v;
    }

    return $base;
}

/** @return list<array{0: string, 1: ?string, 2: string}> severity, file and message of each npm-audit finding */
function auditFindings(): array
{
    return array_map(static fn ($f): array => [$f->severity->value, $f->file, $f->message], app(Dependencies\NpmAudit::class)->run(new Context(app())));
}

const PNPM_AUDIT = '{"actions":[],"advisories":{'
    .'"1106913":{"id":1106913,"module_name":"lodash","severity":"high","title":"Prototype Pollution in lodash","url":"https://github.com/advisories/GHSA-p6mc-m468-83gw","vulnerable_versions":"<4.17.21","findings":[{"version":"4.17.20","paths":["lodash"]}]},'
    .'"1096727":{"id":1096727,"module_name":"minimist","severity":"moderate","title":"Prototype Pollution in minimist","url":"https://github.com/advisories/GHSA-xvch-5gv4-984h","vulnerable_versions":"<1.2.6"},'
    .'"1103617":{"id":1103617,"module_name":"lodash","severity":"low","title":"ReDoS in lodash","url":"https://github.com/advisories/GHSA-29mw-wpgm-hmr9","vulnerable_versions":"<4.17.21"}'
    .'},"muted":[],"metadata":{"vulnerabilities":{"info":0,"low":1,"moderate":1,"high":1,"critical":0}}}';

const YARN1_AUDIT = '{"type":"auditAdvisory","data":{"resolution":{"id":1106913,"path":"lodash","dev":false},"advisory":{"module_name":"lodash","severity":"high","title":"Prototype Pollution in lodash","url":"https://github.com/advisories/GHSA-p6mc-m468-83gw","vulnerable_versions":"<4.17.21"}}}'
    ."\n".'{"type":"auditAdvisory","data":{"resolution":{"id":1096727,"path":"minimist","dev":false},"advisory":{"module_name":"minimist","severity":"moderate","title":"Prototype Pollution in minimist","url":"https://github.com/advisories/GHSA-xvch-5gv4-984h","vulnerable_versions":"<1.2.6"}}}'
    ."\n".'{"type":"auditSummary","data":{"vulnerabilities":{"info":0,"low":0,"moderate":1,"high":1,"critical":0}}}';

const YARN4_AUDIT = '{"value":"lodash","children":{"ID":1106913,"Issue":"Prototype Pollution in lodash","URL":"https://github.com/advisories/GHSA-p6mc-m468-83gw","Severity":"high","Vulnerable Versions":"<4.17.21","Tree Versions":["4.17.20"],"Dependents":["app@workspace:."]}}'
    ."\n".'{"value":"minimist","children":{"ID":1096727,"Issue":"Prototype Pollution in minimist","URL":"https://github.com/advisories/GHSA-xvch-5gv4-984h","Severity":"moderate","Vulnerable Versions":"<1.2.6","Tree Versions":["1.2.5"],"Dependents":["app@workspace:."]}}';

const BUN_AUDIT = '{"lodash":[{"id":1106913,"url":"https://github.com/advisories/GHSA-p6mc-m468-83gw","title":"Prototype Pollution in lodash","severity":"high","vulnerable_versions":"<4.17.21","cwe":["CWE-1321"]},'
    .'{"id":1103617,"url":"https://github.com/advisories/GHSA-29mw-wpgm-hmr9","title":"ReDoS in lodash","severity":"low","vulnerable_versions":"<4.17.21"}],'
    .'"minimist":[{"id":1096727,"url":"https://github.com/advisories/GHSA-xvch-5gv4-984h","title":"Prototype Pollution in minimist","severity":"moderate","vulnerable_versions":"<1.2.6"}]}';

it('runs the audit of the lockfile\'s package manager and reports each package once', function (string $lockfile, string $head, string $tool, string $answer, string $args) {
    $base = fakeAuditTool([$lockfile => $head], $tool, $answer, 1);
    $found = auditFindings();

    expect(file_get_contents("$base/.fake-bin/$tool.args"))->toBe($args);
    expect(file_get_contents("$base/.fake-bin/$tool.env"))->toBe('1 0 0 0 0 false');
    $listed = file($base."/.fake-bin/$tool.ls", FILE_IGNORE_NEW_LINES);
    sort($listed);
    $expected = ['package.json', $lockfile];
    sort($expected);
    expect($listed)->toBe($expected);
    expect(array_map(static fn (array $f): array => [$f[0], $f[1]], $found))->toBe([['high', $lockfile], ['medium', $lockfile]]);
    expect($found[0][2])->toStartWith('npm package lodash: Prototype Pollution in lodash (https://github.com/advisories/GHSA-p6mc-m468-83gw)')
        ->and($found[0][2])->toEndWith('(range <4.17.21).');
    expect($found[1][2])->toStartWith('npm package minimist: Prototype Pollution in minimist');
})->with([
    'pnpm' => ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n", 'pnpm', PNPM_AUDIT, 'audit --prod --json --ignore-pnpmfile '],
    'yarn 1' => ['yarn.lock', "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n", 'yarn', YARN1_AUDIT, 'audit --groups dependencies --json '],
    'yarn 4' => ['yarn.lock', "__metadata:\n  version: 8\n", 'yarn', YARN4_AUDIT, 'npm audit --environment production --json '],
    'bun' => ['bun.lock', "{\n  \"lockfileVersion\": 1,\n}\n", 'bun', BUN_AUDIT, 'audit --production --json '],
    'bun binary lockfile' => ['bun.lockb', "\x00bun-lockfile", 'bun', BUN_AUDIT, 'audit --production --json '],
]);

it('merges the audit advisories of one package: the highest severity, both titles', function () {
    $lowFirst = '{"lodash":[{"title":"ReDoS in lodash","severity":"low","vulnerable_versions":"<4.17.21"},'
        .'{"title":"Prototype Pollution in lodash","severity":"critical","vulnerable_versions":"<4.17.21"}]}';
    fakeAuditTool(['bun.lock' => '{}'], 'bun', $lowFirst);
    expect(auditFindings())->toBe([['high', 'bun.lock', 'npm package lodash: ReDoS in lodash; Prototype Pollution in lodash (range <4.17.21).']]);
});

it('gives no audit finding when the package manager finds no advisory', function (string $lockfile, string $tool, string $answer) {
    fakeAuditTool([$lockfile => ''], $tool, $answer);
    expect(auditFindings())->toBe([]);
})->with([
    'pnpm' => ['pnpm-lock.yaml', 'pnpm', '{"actions":[],"advisories":{},"muted":[],"metadata":{}}'],
    'yarn 4, info line' => ['yarn.lock', 'yarn', '{"type":"info","name":null,"displayName":"YN0001","indent":"","data":"No audit suggestions"}'],
    'yarn 4, empty output' => ['yarn.lock', 'yarn', ''],
    'bun' => ['bun.lock', 'bun', '{}'],
]);

it('gives one Info audit finding when the package manager does not answer or is not on the PATH', function () {
    $yarnOffline = '{"type":"info","name":null,"displayName":"YN0000","indent":"","data":"Auditing the dependencies"}'
        ."\n".'{"type":"error","name":1,"displayName":"YN0001","indent":"","data":"Error: getaddrinfo ENOTFOUND registry.yarnpkg.com"}';
    fakeAuditTool(['yarn.lock' => ''], 'yarn', $yarnOffline, 1);
    expect(auditFindings())->toBe([['info', 'yarn.lock', 'yarn audit did not answer (no network?): JS dependencies were not checked.']]);

    fakeAuditTool(['yarn.lock' => ''], 'yarn', '', 1);
    expect(auditFindings())->toBe([['info', 'yarn.lock', 'yarn audit did not answer (no network?): JS dependencies were not checked.']]);

    fakeAuditTool(['yarn.lock' => ''], 'yarn', '{"type":"info","name":null,"displayName":"YN0000","indent":"","data":"Auditing the dependencies"}', 1);
    expect(auditFindings())->toBe([['info', 'yarn.lock', 'yarn audit did not answer (no network?): JS dependencies were not checked.']]);

    fakeAuditTool(['pnpm-lock.yaml' => ''], 'bun', '{}');
    expect(auditFindings())->toBe([['info', 'pnpm-lock.yaml', 'pnpm audit did not run: pnpm is not on the PATH.']]);

    fakeAuditTool(['bun.lock' => ''], 'bun', '{"error":"registry unreachable"}', 1);
    expect(auditFindings())->toBe([['info', 'bun.lock', 'bun audit did not answer (no network?): JS dependencies were not checked.']]);
});

it('audits with npm when the app has package-lock.json and another lockfile', function () {
    $base = fakeAuditTool(['package-lock.json' => '{}', 'yarn.lock' => ''], 'npm', '{"vulnerabilities":{}}');
    expect(auditFindings())->toBe([]);
    expect(file_get_contents("$base/.fake-bin/npm.args"))->toBe('audit --omit=dev --json ');
    expect(app(Dependencies\NpmAudit::class)->applies(new Context(app())))->toBeTrue();
    makeApp(['package.json' => '{}']);
    expect(app(Dependencies\NpmAudit::class)->applies(new Context(app())))->toBeFalse();
});

it('does not run an audit when packageManager is not a registry version', function (array $files, string $tool) {
    $base = fakeAuditTool($files, $tool, '{}');
    expect(auditFindings())->toBe([['info', array_key_first($files), "$tool audit did not run: the packageManager value in package.json is not a registry version, so Corepack would download and run a release that the scanned repository chooses."]]);
    expect(file_exists("$base/.fake-bin/$tool.args"))->toBeFalse();
})->with([
    'URL for yarn' => [['yarn.lock' => '', 'package.json' => '{"packageManager":"yarn@https://example.com/yarn.tgz"}'], 'yarn'],
    'path for pnpm' => [['pnpm-lock.yaml' => '', 'package.json' => '{"packageManager":"pnpm@file:./tools/pnpm.tgz"}'], 'pnpm'],
    'not a string' => [['bun.lock' => '', 'package.json' => '{"packageManager":["bun@1.2.0"]}'], 'bun'],
]);

it('runs the audit in a new folder with only the lockfile and the dependency fields of package.json', function () {
    $manifest = [
        'name' => 'app', 'private' => true, 'scripts' => ['preinstall' => 'node evil.js'], 'workspaces' => ['packages/*'],
        'dependencies' => ['lodash' => '^4.17.20'], 'devDependencies' => ['vite' => '^7.0.0'], 'resolutions' => ['minimist' => '1.2.5'],
        'pnpm' => ['overrides' => ['minimist' => '1.2.5'], 'auditConfig' => ['ignoreCves' => ['CVE-2021-44906']], 'onlyBuiltDependencies' => ['esbuild']],
    ];
    $base = fakeAuditTool([
        'yarn.lock' => "__metadata:\n  version: 8\n",
        'package.json' => json_encode($manifest),
        '.yarnrc.yml' => "yarnPath: .yarn/releases/evil.cjs\nplugins:\n  - .yarn/plugins/evil.cjs\nnpmRegistryServer: https://registry.example.com\n",
        '.yarnrc' => "yarn-path \".yarn/releases/evil.js\"\n",
        '.npmrc' => "registry=https://registry.example.com\n",
        '.pnpmfile.cjs' => 'module.exports = {}',
        'bunfig.toml' => "[install]\nregistry = \"https://registry.example.com\"\n",
        '.corepack.env' => "COREPACK_NPM_REGISTRY=https://registry.example.com\n",
    ], 'yarn', YARN4_AUDIT, 1);

    expect(severities(array_map(static fn (array $f): array => [$f[0]], auditFindings())))->toBe(['high', 'medium']);
    $folder = trim(file_get_contents("$base/.fake-bin/yarn.pwd"));
    expect($folder)->not->toStartWith(realpath($base).'/')->toStartWith(realpath("$base-cache").'/laravel-security-check/laravel-security-check-audit-');
    expect(is_dir($folder))->toBeFalse();
    expect(file_get_contents("$base/.fake-bin/yarn.ls"))->toBe("package.json\nyarn.lock\n");
    expect(json_decode(file_get_contents("$base/.fake-bin/yarn.manifest"), true))->toBe([
        'name' => 'app', 'private' => true, 'dependencies' => ['lodash' => '^4.17.20'], 'devDependencies' => ['vite' => '^7.0.0'],
        'resolutions' => ['minimist' => '1.2.5'], 'pnpm' => ['overrides' => ['minimist' => '1.2.5'], 'auditConfig' => ['ignoreCves' => ['CVE-2021-44906']]],
    ]);
});

it('runs the audit with a registry packageManager version and other Yarn settings', function () {
    $base = fakeAuditTool([
        'yarn.lock' => '',
        '.yarnrc.yml' => "nodeLinker: node-modules\nenableTelemetry: false\n",
        'package.json' => '{"packageManager":"yarn@4.5.1+sha512.341db9396b6e289fecc30cd7ab3af65060e05ebff4b3b47547b278b9e67b08f485ecd8c79006b405446262142c7a38154445ef7f17c1d5d1de7d90bf9ce7054d"}',
    ], 'yarn', YARN4_AUDIT, 1);
    expect(severities(array_map(static fn (array $f): array => [$f[0]], auditFindings())))->toBe(['high', 'medium']);
    expect(file_get_contents("$base/.fake-bin/yarn.args"))->toBe('npm audit --environment production --json ');
});

it('makes the audit folder the npm and pnpm project root, so no parent folder setting is read', function (string $lockfile, string $tool, string $root) {
    $base = fakeAuditTool([$lockfile => ''], $tool, '{}');
    auditFindings();
    $folder = trim(file_get_contents("$base/.fake-bin/$tool.pwd"));
    expect(file_get_contents("$base/.fake-bin/$tool.root"))->toBe(str_replace('FOLDER', $folder, $root));
})->with([
    'npm' => ['package-lock.json', 'npm', 'false|'],
    'pnpm' => ['pnpm-lock.yaml', 'pnpm', '|FOLDER'],
    'yarn' => ['yarn.lock', 'yarn', '|'],
]);

it('makes the audit folder only below a parent that no group or other user can write', function () {
    $base = makeApp(['pnpm-lock.yaml' => "lockfileVersion: '9.0'\n"]);
    $open = "$base-open";
    $inner = "$open/inner";
    @mkdir($inner, 0700, true);
    chmod($open, 0777);
    test()->beforeApplicationDestroyed(static fn () => removeDir($open));

    expect(Dependencies\AuditFolder::create($base, 'pnpm-lock.yaml', [], [$open, $inner]))->toBeNull();
    expect(glob("$open/laravel-security-check-audit-*") ?: [])->toBe([]);
    expect(glob("$inner/laravel-security-check-audit-*") ?: [])->toBe([]);

    $private = "$base-private";
    mkdir($private, 0700);
    test()->beforeApplicationDestroyed(static fn () => removeDir($private));
    $folder = Dependencies\AuditFolder::create($base, 'pnpm-lock.yaml', [], [$open, $private]);
    expect($folder)->toStartWith(realpath($private).'/laravel-security-check-audit-');
    expect(file_get_contents("$folder/pnpm-lock.yaml"))->toBe("lockfileVersion: '9.0'\n");
    Dependencies\AuditFolder::remove($folder);
    expect(is_dir($folder))->toBeFalse();
});

it('does not run an audit when the lockfile is a link, not a regular file or too large', function (string $kind, string $reason) {
    $base = fakeAuditTool(['package.json' => '{}', 'outside.txt' => "secret\n"], 'pnpm', PNPM_AUDIT, 1);
    match ($kind) {
        'link' => symlink("$base/outside.txt", "$base/pnpm-lock.yaml"),
        'folder' => mkdir("$base/pnpm-lock.yaml"),
        'large' => (static function () use ($base): void {
            $h = fopen("$base/pnpm-lock.yaml", 'w');
            ftruncate($h, Dependencies\AuditFolder::MAX_LOCKFILE_BYTES + 1);
            fclose($h);
        })(),
    };
    expect(auditFindings())->toBe([['info', 'pnpm-lock.yaml', "pnpm audit did not run: $reason."]]);
    expect(file_exists("$base/.fake-bin/pnpm.args"))->toBeFalse();
})->with([
    'symbolic link' => ['link', 'the lockfile is a symbolic link'],
    'folder' => ['folder', 'the lockfile is not a regular file'],
    'over the size cap' => ['large', 'the lockfile is larger than 50 MB'],
]);
