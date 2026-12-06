<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Olgun\SecurityCheck\Finding;
use Olgun\SecurityCheck\Report;
use Olgun\SecurityCheck\Severity;

/** A report with the given findings: 3 checks, 2 files read. */
function reportOf(Finding ...$findings): Report
{
    return new Report(array_values($findings), ['npm-audit'], 3, 2, suppressed: 1, durationMs: 12, baselined: 2);
}

/** A code line in ISO-8859-9, as an old source file holds it: "şifre" is not valid UTF-8 there. */
const LATIN_LINE = "DB::raw(\"\xFEifre = '\$x'\")";

it('gives output for each name in Report::FORMATS', function (string $format) {
    $report = reportOf(new Finding('raw-sql', Severity::High, 'Raw SQL.', 'Bind it.', 'app/A.php', 3, 'DB::raw($x)'));

    expect($report->format($format))->toBeString()->not->toBe('');
})->with(Report::FORMATS);

it('refuses an unknown --format with exit 2 and names the formats', function () {
    makeApp([]);

    $code = Artisan::call('security:check', ['--format' => 'yaml', '--only' => 'config']);

    expect($code)->toBe(2)
        ->and(Artisan::output())->toContain('--format must be one of: '.implode(', ', Report::FORMATS));
});

it('keeps JSON and SARIF valid when a message or a code line is not UTF-8', function (string $format) {
    $report = reportOf(new Finding('raw-sql', Severity::High, 'Raw SQL in '.LATIN_LINE, 'Bind it.', 'app/A.php', 3, LATIN_LINE));

    $out = $report->format($format);
    $data = json_decode($out, true);

    expect($out)->not->toBe('')
        ->and(json_last_error())->toBe(JSON_ERROR_NONE)
        ->and($data)->toBeArray();
})->with(['json', 'sarif']);

it('gives the counts, the CWE and the OWASP category of each finding in JSON', function () {
    $report = reportOf(
        new Finding('raw-sql', Severity::High, 'Raw SQL.', 'Bind it.', 'app/A.php', 3, 'DB::raw($x)'),
        new Finding('debug-leftovers', Severity::Low, 'dd() left.', 'Remove it.', 'app/B.php', 9),
    );

    $data = json_decode($report->json(), true);

    expect($data['counts'])->toBe(['high' => 1, 'medium' => 0, 'low' => 1, 'info' => 0])
        ->and($data['checks'])->toBe(3)
        ->and($data['files_read'])->toBe(2)
        ->and($data['suppressed'])->toBe(1)
        ->and($data['baselined'])->toBe(2)
        ->and($data['skipped'])->toBe(['npm-audit'])
        ->and($data['findings'][0])->toMatchArray(['check' => 'raw-sql', 'line' => 3, 'cwe' => 'CWE-89', 'owasp' => 'A03:2021-Injection'])
        ->and($data['findings'][1]['cwe'])->toBe('CWE-489');
});

it('gives one GitHub annotation for each finding: a new line in a file name or message starts no new workflow command', function () {
    $report = reportOf(
        new Finding('raw-sql', Severity::High, "Raw SQL.\n::add-mask::x", "Bind it.\r\n::stop-commands::t", "app/a:b,c\n::error::x.php", 3),
        new Finding('debug-leftovers', Severity::Medium, '100% sure', 'Remove it.', null, null),
        new Finding('env-outside-config', Severity::Info, 'Info.', 'Use config().', 'app/C.php', 0),
    );

    $lines = explode("\n", $report->github());

    expect($lines)->toHaveCount(3)
        ->and($lines[0])->toStartWith('::error title=raw-sql,file=app/a%3Ab%2Cc%0A%3A%3Aerror%3A%3Ax.php,line=3::')
        ->and($lines[0])->toContain('Raw SQL.%0A::add-mask::x Fix: Bind it.%0D%0A::stop-commands::t')
        ->and($lines[1])->toBe('::warning title=debug-leftovers::100%25 sure Fix: Remove it.')
        ->and($lines[2])->toBe('::notice title=env-outside-config,file=app/C.php::Info. Fix: Use config().');
});

it('keeps each Markdown finding in one table row: a pipe or a new line in the message does not split the row', function () {
    $report = reportOf(new Finding('raw-sql', Severity::High, "a | b\nc", "d |\r\ne", 'app/A.php', 3));

    $md = $report->markdown();
    $rows = array_values(array_filter(explode("\n", $md), static fn (string $l): bool => str_starts_with($l, '| **HIGH**')));

    expect($rows)->toHaveCount(1)
        ->and($rows[0])->toBe('| **HIGH** | `raw-sql` | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | `app/A.php:3` | a \| b c **Fix:** d \| e |')
        ->and($md)->toContain('> Suppressed: 1 · Baselined: 2');
});

it('says in Markdown that there are no findings when the report is empty', function () {
    expect(reportOf()->markdown())->toEndWith('No security findings reported.');
});

it('gives JUnit XML that parses when a message holds <, & and quotes, with one failure for each finding', function () {
    $report = reportOf(
        new Finding('raw-sql', Severity::High, 'A <b> & "c" \'d\'', 'Fix </failure> it.', 'app/A.php', 3, '$a < $b && "x"'),
        new Finding('debug-leftovers', Severity::Low, 'dd()', 'Remove.', null, null),
    );

    $xml = simplexml_load_string($report->junit());

    expect($xml)->not->toBeFalse()
        ->and((string) $xml->testsuite['failures'])->toBe('2')
        ->and((string) $xml->testsuite['tests'])->toBe('3')
        ->and((string) $xml->testsuite->testcase[0]['name'])->toBe('app/A.php:3')
        ->and((string) $xml->testsuite->testcase[0]->failure['type'])->toBe('HIGH (CWE-89)')
        ->and((string) $xml->testsuite->testcase[0]->failure['message'])->toBe('A <b> & "c" \'d\'')
        ->and((string) $xml->testsuite->testcase[0]->failure)->toContain('Fix </failure> it.')
        ->and((string) $xml->testsuite->testcase[1]['name'])->toBe('app');
});

it('gives one passing JUnit test case when the report is empty', function () {
    $xml = simplexml_load_string(reportOf()->junit());

    expect((string) $xml->testsuite['failures'])->toBe('0')
        ->and((string) $xml->testsuite->testcase[0]['name'])->toBe('all-checks');
});

it('ends the text report with the counts, the skipped checks and the ignored, baselined and time numbers', function () {
    $report = reportOf(new Finding('raw-sql', Severity::Medium, 'Raw SQL.', 'Bind it.', 'app/A.php', 3, 'DB::raw($x)'));

    $lines = explode("\n", $report->text());

    expect($lines[0])->toBe('MEDIUM app/A.php:3  [raw-sql] Raw SQL.')
        ->and($lines[1])->toBe('       DB::raw($x)')
        ->and($lines[2])->toBe('       Fix: Bind it.')
        ->and(end($lines))->toBe('3 checks, 2 files read (0 over 1 MB skipped as data), 1 checks skipped (npm-audit). Findings: 0 high, 1 medium, 0 low, 0 info (1 ignored, 2 baselined, 12 ms).');
});
