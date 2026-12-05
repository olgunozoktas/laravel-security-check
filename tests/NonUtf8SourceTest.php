<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\ResultCache;
use Olgun\SecurityCheck\Runner;

/**
 * An app's own check (app/SecurityChecks/) builds its Finding itself, so no BaseCheck cleans its code line: the byte
 * 0xFE ("ş" in ISO-8859-9) stays, and the line is not valid UTF-8.
 */
const LATIN_APP = ['app/SecurityChecks/RawLatinLine.php' => <<<'PHP'
        <?php
        namespace App\SecurityChecks;
        use Olgun\SecurityCheck\{Check, Context, Finding, Severity};
        final class RawLatinLine implements Check
        {
            public function name(): string { return 'raw-latin-line'; }
            public function group(): string { return 'code'; }
            public function applies(Context $context): bool { return true; }
            public function run(Context $context): array
            {
                return [new Finding('raw-latin-line', Severity::Low, 'Latin line.', 'Fix it.', 'app/A.php', 2, "// \xFEifre")];
            }
        }
        PHP,
    'app/SecurityChecks/RawLatinFileLine.php' => <<<'PHP'
        <?php
        namespace App\SecurityChecks;
        use Olgun\SecurityCheck\{Context, FileCheck, Finding, Severity};
        final class RawLatinFileLine implements FileCheck
        {
            public function name(): string { return 'raw-latin-file-line'; }
            public function group(): string { return 'code'; }
            public function applies(Context $context): bool { return true; }
            public function run(Context $context): array { return []; }
            public function files(Context $context): array { return ['app/A.php']; }
            public function checkFile(string $file, Context $context): array
            {
                return [new Finding('raw-latin-file-line', Severity::Low, 'Latin line.', 'Fix it.', $file, 2, "// \xFEifre")];
            }
        }
        PHP,
    'app/A.php' => "<?php\n// x\n",
];

it('writes a baseline that parses and still matches the finding when its code line is not UTF-8', function () {
    $dir = makeApp(LATIN_APP);

    $code = Artisan::call('security:check', ['--only' => 'raw-latin-line', '--generate-baseline' => 'security-baseline.json']);
    $data = json_decode((string) file_get_contents($dir.'/security-baseline.json'), true);

    expect($code)->toBe(0)
        ->and($data)->toBeArray()
        ->and($data['entries'])->toHaveCount(1);

    Artisan::call('security:check', ['--only' => 'raw-latin-line', '--baseline' => 'security-baseline.json', '--json' => true]);
    $json = json_decode(Artisan::output(), true);

    expect($json['baselined'])->toBe(1)
        ->and($json['findings'])->toBe([]);
});

it('writes a result cache that the next run reads when a file check gives a code line that is not UTF-8', function () {
    $dir = makeApp(LATIN_APP);
    $cachePath = $dir.'/storage/framework/cache/sc.json';

    $ctx1 = new Context(app());
    (new Runner())->run($ctx1, ['raw-latin-file-line'], [], null, new ResultCache($cachePath, $ctx1->cacheFingerprint()));

    $ctx2 = new Context(app());
    $cache2 = new ResultCache($cachePath, $ctx2->cacheFingerprint());
    $report = (new Runner())->run($ctx2, ['raw-latin-file-line'], [], null, $cache2);

    expect(json_decode((string) file_get_contents($cachePath), true))->toBeArray()
        ->and($cache2->hits())->toBe(1)
        ->and($report->findings())->toHaveCount(1);
});

it('prints valid JSON from the command when an app check gives a code line that is not UTF-8', function () {
    makeApp(LATIN_APP);

    Artisan::call('security:check', ['--only' => 'raw-latin-line', '--json' => true]);
    $json = json_decode(Artisan::output(), true);

    expect($json)->toBeArray()
        ->and($json['findings'])->toHaveCount(1)
        ->and($json['findings'][0]['code'])->toBe("// \u{FFFD}ifre");
});
