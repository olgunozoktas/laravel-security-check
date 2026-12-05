<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Olgun\SecurityCheck\GitDiff;

/** Runs git in the fixture repository with a fixed author, so no global git config is needed. */
function git(string $dir, string $args): void
{
    exec('git -C '.escapeshellarg($dir).' -c user.name=t -c user.email=t@example.test -c commit.gpgsign=false '.$args.' 2>&1', $out, $code);
    expect($code)->toBe(0, implode("\n", $out));
}

/** A git repository with one commit (tag "base") of three files. */
function gitApp(): string
{
    $dir = makeApp(['app/Keep.php' => "<?php\n", 'app/Change.php' => "<?php\n", 'app/Gone.php' => "<?php\n"]);
    git($dir, 'init -q');
    git($dir, 'add -A');
    git($dir, 'commit -q -m base');
    git($dir, 'tag base');

    return $dir;
}

it('gives null when the folder is not a git repository, or when no ref and no --staged are given', function () {
    $dir = makeApp(['app/A.php' => "<?php\n"]);

    expect(GitDiff::changedFiles($dir, 'HEAD'))->toBeNull()
        ->and(GitDiff::changedFiles(gitApp(), null))->toBeNull()
        ->and(GitDiff::changedFiles(gitApp(), ''))->toBeNull();
});

it('lists the added and changed files against a ref, sorted, and never a deleted file', function () {
    $dir = gitApp();
    file_put_contents($dir.'/app/Change.php', "<?php\n// changed\n");
    unlink($dir.'/app/Gone.php');
    @mkdir($dir.'/app/New');
    file_put_contents($dir.'/app/New/Added.php', "<?php\n");
    git($dir, 'add -A');
    git($dir, 'commit -q -m next');

    expect(GitDiff::changedFiles($dir, 'base'))->toBe(['app/Change.php', 'app/New/Added.php']);
});

it('lists only the staged files with --staged', function () {
    $dir = gitApp();
    file_put_contents($dir.'/app/Change.php', "<?php\n// staged\n");
    file_put_contents($dir.'/app/Keep.php', "<?php\n// not staged\n");
    git($dir, 'add app/Change.php');

    expect(GitDiff::changedFiles($dir, null, staged: true))->toBe(['app/Change.php']);
});

it('gives null for a ref that git does not know', function () {
    expect(GitDiff::changedFiles(gitApp(), 'no-such-ref'))->toBeNull();
});

it('refuses a ref that starts with a dash, so git never reads it as an option that writes a file', function () {
    $dir = gitApp();
    file_put_contents($dir.'/app/Change.php', "<?php\n// changed\n");

    expect(GitDiff::changedFiles($dir, '--output=pwned.txt'))->toBeNull()
        ->and(is_file($dir.'/pwned.txt'))->toBeFalse();
});

it('exits 2 from the command for a --diff ref that starts with a dash, and writes no file', function () {
    $dir = gitApp();

    $code = Artisan::call('security:check', ['--diff' => '--output=pwned.txt', '--only' => 'config']);

    expect($code)->toBe(2)
        ->and(Artisan::output())->toContain('Unable to resolve changed files via git.')
        ->and(is_file($dir.'/pwned.txt'))->toBeFalse();
});
