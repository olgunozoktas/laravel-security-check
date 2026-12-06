<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Check;
use Olgun\SecurityCheck\CheckRegistry;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\PostFileCheck;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\ResultCache;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\SharedWork;

/**
 * `--profile` counts the file reads and the parsed views of a run, and names for each one the check that asked for it
 * first: that check pays for it, and the checks after it get the cached copy. These tests hold the counts, the asker
 * of each kind of check, and the text and JSON that print them.
 */

/** A FileCheck that asks for the PHP code view of each PHP file: one read and one view for each file. */
function countingFileCheck(string $name): FileCheck
{
    return new class($name) implements FileCheck
    {
        public function __construct(private readonly string $checkName) {}

        public function name(): string { return $this->checkName; }

        public function group(): string { return 'code'; }

        public function applies(Context $context): bool { return true; }

        public function run(Context $context): array { return []; }

        public function files(Context $context): array { return $context->phpFiles(); }

        public function checkFile(string $file, Context $context): array
        {
            $context->files->phpCodeText($file);

            return [];
        }
    };
}

/** Asks for the PHP code view of each PHP file of the app. */
function askAllCodeViews(Context $context): void
{
    foreach ($context->phpFiles() as $file) {
        $context->files->phpCodeText($file);
    }
}

/** A check that reads in applies() ('applies'), in run() ('run') or in a runGlobal() pass ('global'). */
function countingCheck(string $name, string $where): Check
{
    if ($where === 'global') {
        return new class($name) implements PostFileCheck
        {
            public function __construct(private readonly string $checkName) {}

            public function name(): string { return $this->checkName; }

            public function group(): string { return 'code'; }

            public function applies(Context $context): bool { return true; }

            public function run(Context $context): array { return []; }

            public function files(Context $context): array { return []; }

            public function checkFile(string $file, Context $context): array { return []; }

            public function runGlobal(Context $context): array
            {
                askAllCodeViews($context);

                return [];
            }
        };
    }

    return new class($name, $where) implements Check
    {
        public function __construct(private readonly string $checkName, private readonly string $where) {}

        public function name(): string { return $this->checkName; }

        public function group(): string { return 'config'; }

        public function applies(Context $context): bool
        {
            if ($this->where === 'applies') {
                askAllCodeViews($context);
            }

            return true;
        }

        public function run(Context $context): array
        {
            if ($this->where === 'run') {
                askAllCodeViews($context);
            }

            return [];
        }
    };
}

/** Five small PHP files. */
function makeFivePhpFiles(): void
{
    $files = [];
    for ($i = 0; $i < 5; $i++) {
        $files["app/F{$i}.php"] = "<?php\n// note {$i}\n\$a = 'text {$i}';\n";
    }
    makeApp($files);
}

it('gives each read and view to the FileCheck that asks first, in either order', function () {
    makeFivePhpFiles();

    foreach ([['alpha', 'beta'], ['beta', 'alpha']] as $order) {
        $registry = new CheckRegistry();
        $registry->run(array_map('countingFileCheck', $order), new Context(app()));

        // The second check gets each view from the cache, so it asked for nothing first.
        expect($registry->lastSharedCounts())->toBe([
            'reads' => [$order[0] => 5],
            'tokenizer' => [$order[0] => 5],
        ]);
    }
});

it('gives the reads in applies() to the file lists, and the reads in run() and runGlobal() to the check', function (string $where, string $asker) {
    makeFivePhpFiles();

    $registry = new CheckRegistry();
    $registry->run([countingCheck('reader', $where)], new Context(app()));

    expect($registry->lastSharedCounts())->toBe([
        'reads' => [$asker => 5],
        'tokenizer' => [$asker => 5],
    ]);
})->with([
    'applies()' => ['applies', SharedWork::LISTS],
    'run()' => ['run', 'reader'],
    'runGlobal()' => ['global', 'reader'],
]);

it('counts only the reads and views of the most recent run, and names no check after the run', function () {
    makeFivePhpFiles();
    $context = new Context(app());

    $first = new CheckRegistry();
    $first->run([countingFileCheck('alpha')], $context);
    expect($first->lastSharedCounts()['reads'])->toBe(['alpha' => 5]);

    // The same files again: each view is in the cache, so this run built nothing.
    $second = new CheckRegistry();
    $second->run([countingFileCheck('alpha')], $context);
    expect($second->lastSharedCounts())->toBe(['reads' => [], 'tokenizer' => []]);

    // A read after the run (for example the ignore filter) is not given to the last check.
    makeApp(['app/Late.php' => "<?php\n\$late = 1;\n"]);
    $late = new Context(app());
    (new CheckRegistry())->run([countingFileCheck('alpha')], $late);
    $late->files->text('composer.json');
    expect($late->files->sharedWork()->counts()['reads'])->toBe(['alpha' => 1, SharedWork::OUTSIDE => 1]);
});

it('counts each read and each view as one, the same as the time', function () {
    makeApp([
        'app/A.php' => "<?php\n// note\n\$a = `ls \$dir`;\n",
        'resources/views/a.blade.php' => "{{-- note --}}\n<p>{{ \$a }}</p>\n",
        'resources/js/a.js' => "// note\nlet a = 1;\n",
    ]);
    $files = (new Context(app()))->files;
    $files->sharedWork()->asking('one');

    $files->text('app/A.php');
    $files->text('app/A.php');
    expect($files->sharedWork()->counts())->toBe(['reads' => ['one' => 1], 'tokenizer' => []]);

    $files->phpCodeText('app/A.php');
    $files->phpTaint('app/A.php');
    $files->commentsByLine('app/A.php');
    $files->sharedWork()->asking('two');
    $files->bladeText('resources/views/a.blade.php');
    $files->jsText('resources/js/a.js');

    expect($files->sharedWork()->counts())->toBe([
        'reads' => ['one' => 1, 'two' => 2],
        'tokenizer' => ['one' => 3, 'two' => 2],
    ]);
});

it('prints the count and the top 3 first askers on the shared lines, and shared_files in the JSON', function () {
    $counts = [
        'reads' => ['d' => 1, 'a' => 40, 'c' => 5, SharedWork::LISTS => 20],
        'tokenizer' => ['a' => 7],
    ];
    $report = new Report([], [], 1, 2, timings: ['a' => 1.0], shared: ['lists' => 1.0, 'reads' => 2.0, 'tokenizer' => 3.0], sharedCounts: $counts);

    expect($report->sharedCounts())->toBe([
        'reads' => ['count' => 66, 'first' => ['a' => 40, SharedWork::LISTS => 20, 'c' => 5, 'd' => 1]],
        'tokenizer' => ['count' => 7, 'first' => ['a' => 7]],
    ]);

    $lines = explode("\n", $report->profileText());
    expect($lines[3])->toMatch('/^  \(file reads\) +2\.00 ms  66 files; first asked by: a 40, \(file lists\) 20, c 5$/')
        ->and($lines[4])->toMatch('/^  \(tokenizer\) +3\.00 ms  7 views; first asked by: a 7$/');

    expect(json_decode($report->json(), true)['shared_files'])->toBe([
        'reads' => ['count' => 66, 'first' => ['a' => 40, SharedWork::LISTS => 20, 'c' => 5, 'd' => 1]],
        'tokenizer' => ['count' => 7, 'first' => ['a' => 7]],
    ]);

    // Without counts the lines keep their old form, and the JSON says zero.
    $old = new Report([], [], 1, 2, shared: ['lists' => 1.0, 'reads' => 2.0, 'tokenizer' => 3.0]);
    $oldLines = explode("\n", $old->profileText());
    expect($oldLines[3])->toMatch('/^  \(file reads\) +2\.00 ms$/')
        ->and($oldLines[4])->toMatch('/^  \(tokenizer\) +3\.00 ms$/')
        ->and(json_decode($old->json(), true)['shared_files'])->toBe([
            'reads' => ['count' => 0, 'first' => []],
            'tokenizer' => ['count' => 0, 'first' => []],
        ]);
});

it('gives the counts of the run to the report', function () {
    $query = "DB::select(\"SELECT * FROM users WHERE email = '\" . \$request->input('e') . \"'\");\n";
    makeApp(['app/Http/C.php' => "<?php\n".$query]);

    $report = (new Runner())->run(new Context(app()), ['raw-sql']);
    $counted = json_decode($report->json(), true)['shared_files'];

    expect($counted['reads'])->toBe(['count' => 1, 'first' => ['raw-sql' => 1]])
        ->and($counted['tokenizer']['count'])->toBeGreaterThan(0)
        ->and(array_keys($counted['tokenizer']['first']))->toBe(['raw-sql'])
        ->and($report->profileText())->toContain('1 files; first asked by: raw-sql 1');
});

it('keeps the cache key of a file: the names of its checks in run order', function () {
    $dir = makeApp(['app/A.php' => "<?php\n\$a = 1;\n"]);
    $cachePath = $dir.'/storage/framework/cache/sc.json';

    $run = static function (array $names) use ($cachePath): ResultCache {
        $context = new Context(app());
        $cache = new ResultCache($cachePath, $context->cacheFingerprint());
        (new CheckRegistry())->run(array_map('countingFileCheck', $names), $context, $cache);
        $cache->persist();

        return $cache;
    };

    expect($run(['alpha'])->misses())->toBe(1)
        ->and($run(['alpha'])->hits())->toBe(1)
        // Another set of checks on the same file is another key.
        ->and($run(['alpha', 'beta'])->misses())->toBe(1)
        ->and($run(['alpha', 'beta'])->hits())->toBe(1);
});
