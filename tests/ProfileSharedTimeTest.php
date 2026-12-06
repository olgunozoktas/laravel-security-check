<?php

declare(strict_types=1);

use Olgun\SecurityCheck\CheckRegistry;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Check;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\PostFileCheck;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\Runner;

/**
 * The first check that asks for a view of a file pays to read and tokenize it; later checks get the cached view. These
 * tests hold that `--profile` puts that shared work on its own lines and not on the check that asked first.
 */

/** A FileCheck that only asks for the comment-and-string-stripped PHP view of each file: its own work is almost nil. */
function viewReader(string $name): FileCheck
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

/** Asks for the PHP view of each file of the app: what the checks below do in run(), runGlobal() or applies(). */
function readAllViews(Context $context): void
{
    foreach ($context->phpFiles() as $file) {
        $context->files->phpCodeText($file);
    }
}

/** A check that is not a FileCheck and reads each PHP file itself in run(). */
function wholeAppReader(string $name): Check
{
    return new class($name) implements Check
    {
        public function __construct(private readonly string $checkName) {}

        public function name(): string { return $this->checkName; }

        public function group(): string { return 'config'; }

        public function applies(Context $context): bool { return true; }

        public function run(Context $context): array
        {
            readAllViews($context);

            return [];
        }
    };
}

/** A PostFileCheck that visits no file, and reads each PHP file in its repository-wide runGlobal() pass. */
function globalPassReader(string $name): PostFileCheck
{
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
            readAllViews($context);

            return [];
        }
    };
}

/** A check that reads each PHP file in applies(), before the checks run: that time is in the (file lists) line. */
function appliesReader(string $name): Check
{
    return new class($name) implements Check
    {
        public function __construct(private readonly string $checkName) {}

        public function name(): string { return $this->checkName; }

        public function group(): string { return 'config'; }

        public function applies(Context $context): bool
        {
            readAllViews($context);

            return true;
        }

        public function run(Context $context): array { return []; }
    };
}

/** 30 PHP files of 1,500 lines with comments and strings, so the tokenizer pass costs some ms. */
function makeTokenizerHeavyApp(): void
{
    $line = "\$a = 'text'; // a comment\n/* block */ \$b = strtoupper(\"x {\$a}\");\n";
    $files = [];
    for ($i = 0; $i < 30; $i++) {
        $files["app/Big{$i}.php"] = "<?php\n".str_repeat($line, 750);
    }
    makeApp($files);
}

/** @return float the ms of all shared work of the registry's last run */
function sharedTotal(CheckRegistry $registry): float
{
    $shared = $registry->lastShared();

    return $shared['reads'] + $shared['tokenizer'];
}

it('keeps the file reads and the tokenizer pass out of the FileCheck that asks first, in either order', function () {
    makeTokenizerHeavyApp();

    foreach ([['first', 'second'], ['second', 'first']] as $order) {
        $registry = new CheckRegistry();
        $registry->run(array_map('viewReader', $order), new Context(app()));
        $timings = $registry->lastTimings();
        $shared = $registry->lastShared();

        expect($shared['reads'])->toBeGreaterThan(0.0)
            ->and($shared['tokenizer'])->toBeGreaterThan(0.0)
            // Before the change, the check that ran first held all of the shared time.
            ->and($timings[$order[0]])->toBeLessThan(0.25 * sharedTotal($registry))
            ->and($timings[$order[1]])->toBeLessThan(0.25 * sharedTotal($registry));
    }
});

it('keeps the shared work out of a check that is not a FileCheck, and out of a runGlobal() pass', function (string $make) {
    makeTokenizerHeavyApp();

    $registry = new CheckRegistry();
    $registry->run([$make('reads-all')], new Context(app()));

    expect(sharedTotal($registry))->toBeGreaterThan(0.0)
        ->and($registry->lastTimings()['reads-all'])->toBeLessThan(0.25 * sharedTotal($registry));
})->with([
    'run()' => ['wholeAppReader'],
    'runGlobal()' => ['globalPassReader'],
]);

it('keeps the reads that applies() asks for out of the (file lists) line', function () {
    makeTokenizerHeavyApp();

    $registry = new CheckRegistry();
    $registry->run([appliesReader('reads-in-applies')], new Context(app()));

    expect(sharedTotal($registry))->toBeGreaterThan(0.0)
        ->and($registry->lastShared()['lists'])->toBeGreaterThanOrEqual(0.0)
        ->and($registry->lastShared()['lists'])->toBeLessThan(0.25 * sharedTotal($registry));
});

it('counts a file read once, and each parsed view as tokenizer time', function () {
    makeApp([
        'app/A.php' => "<?php\n// note\n\$a = `ls \$dir`; \$b = \$request->input('x');\n",
        'resources/views/a.blade.php' => "{{-- note --}}\n<p>{{ \$a }}</p>\n",
        'resources/js/a.js' => "// note\nlet a = 1;\n",
    ]);
    $files = (new Context(app()))->files;
    expect($files->sharedTimes())->toBe(['reads' => 0, 'tokenizer' => 0]);

    $files->text('app/A.php');
    $afterRead = $files->sharedTimes();
    expect($afterRead['reads'])->toBeGreaterThan(0)
        ->and($afterRead['tokenizer'])->toBe(0);

    $files->text('app/A.php');
    expect($files->sharedTimes())->toBe($afterRead);

    // Each view below must add to the tokenizer counter, and none may add to the reads of a file already read.
    $views = [
        'phpCodeText' => static fn () => $files->phpCodeText('app/A.php'),
        'phpTaint' => static fn () => $files->phpTaint('app/A.php'),
        'commentsByLine' => static fn () => $files->commentsByLine('app/A.php'),
    ];
    foreach ($views as $view => $call) {
        $before = $files->sharedTimes();
        $call();
        $after = $files->sharedTimes();
        expect($after['tokenizer'])->toBeGreaterThan($before['tokenizer'], $view)
            ->and($after['reads'])->toBe($before['reads'], $view);
    }

    foreach (['bladeText' => 'resources/views/a.blade.php', 'jsText' => 'resources/js/a.js'] as $view => $file) {
        $files->text($file);
        $before = $files->sharedTimes();
        $files->{$view}($file);
        expect($files->sharedTimes()['tokenizer'])->toBeGreaterThan($before['tokenizer'], $view);
    }

    expect($files->sharedNs())->toBe(array_sum($files->sharedTimes()));
});

it('prints the shared lines before the check lines and puts shared_ms in the JSON report', function () {
    $report = new Report([], [], 1, 2, durationMs: 50, timings: ['raw-sql' => 3.5], shared: ['lists' => 4.0, 'reads' => 12.25, 'tokenizer' => 30.5]);

    $lines = explode("\n", $report->profileText());
    expect($lines[2])->toMatch('/^  \(file lists\) +4\.00 ms$/')
        ->and($lines[3])->toMatch('/^  \(file reads\) +12\.25 ms$/')
        ->and($lines[4])->toMatch('/^  \(tokenizer\) +30\.50 ms$/')
        ->and($lines[5])->toMatch('/^  raw-sql +3\.50 ms$/');

    expect(json_decode($report->json(), true)['shared_ms'])->toEqual(['lists' => 4, 'reads' => 12.25, 'tokenizer' => 30.5]);

    $old = new Report([], [], 1, 2, timings: ['raw-sql' => 3.5]);
    expect($old->profileText())->not->toContain('(file reads)')
        ->and(json_decode($old->json(), true)['shared_ms'])->toEqual(['lists' => 0, 'reads' => 0, 'tokenizer' => 0]);
});

it('gives the shared time of the run to the report', function () {
    $query = "DB::select(\"SELECT * FROM users WHERE email = '\" . \$request->input('e') . \"'\");\n";
    makeApp(['app/Http/C.php' => "<?php\n".str_repeat("\$a = 'text'; // a comment\n", 1500).$query]);

    $report = (new Runner())->run(new Context(app()), ['raw-sql']);
    $shared = json_decode($report->json(), true)['shared_ms'];

    expect(array_keys($shared))->toBe(['lists', 'reads', 'tokenizer'])
        ->and($shared['reads'])->toBeGreaterThan(0)
        ->and($shared['tokenizer'])->toBeGreaterThan(0)
        ->and($report->profileText())->toContain('(file lists)', '(file reads)', '(tokenizer)', 'raw-sql');
});
