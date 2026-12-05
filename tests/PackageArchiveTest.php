<?php

declare(strict_types=1);

/**
 * The zip that Composer installs is `git archive` of the tag. These tests read that archive (with the working tree's
 * .gitattributes) and check both sides: no development path is in it, and each file that the package needs is.
 */
function archivePaths(): array
{
    $root = dirname(__DIR__);
    if (! is_dir($root.'/.git') && ! is_file($root.'/.git')) {
        test()->markTestSkipped('Not a git checkout: the archive cannot be read.');
    }
    exec('git -C '.escapeshellarg($root).' archive --worktree-attributes HEAD | tar -t 2>&1', $out, $code);
    expect($code)->toBe(0, implode("\n", $out));

    return array_values(array_filter($out, static fn (string $p): bool => ! str_ends_with($p, '/')));
}

/** @return list<string> the tracked files of the repository */
function trackedPaths(string $prefix = ''): array
{
    exec('git -C '.escapeshellarg(dirname(__DIR__)).' ls-files -- '.escapeshellarg($prefix === '' ? '.' : $prefix), $out);

    return $out;
}

it('leaves the tests, the backlog, the change notes, the CI workflow and the agent files out of the archive', function () {
    $dev = array_filter(
        archivePaths(),
        static fn (string $p): bool => preg_match('#^(tests|docs/backlog|docs/changes|\.github)/|^(phpunit\.xml|AGENTS\.md|CLAUDE\.md|CONTRIBUTING\.md|\.gitignore|\.gitattributes)$#', $p) === 1,
    );

    expect(array_values($dev))->toBe([]);
});

it('keeps each tracked file of src/ in the archive', function () {
    $src = trackedPaths('src');

    expect($src)->not->toBe([])
        ->and(array_values(array_diff($src, archivePaths())))->toBe([]);
});

it('keeps composer.json, its bin files, its provider and the files that the README files link to', function () {
    $root = dirname(__DIR__);
    $composer = json_decode((string) file_get_contents($root.'/composer.json'), true);
    $needed = ['composer.json', 'LICENSE', 'README.md', 'config/security-check.php', ...$composer['bin']];
    foreach ($composer['extra']['laravel']['providers'] as $provider) {
        $needed[] = 'src/'.str_replace('\\', '/', substr($provider, strlen('Olgun\\SecurityCheck\\'))).'.php';
    }
    foreach (['README.md' => '', 'docs/README.md' => 'docs/'] as $file => $base) {
        preg_match_all('/\]\(([^)#\s]+)\)/', (string) file_get_contents($root.'/'.$file), $m);
        foreach ($m[1] as $link) {
            if (! preg_match('#^[a-z]+:#i', $link)) {
                $needed[] = $base.$link;
            }
        }
    }
    $needed = array_values(array_unique($needed));

    expect(count($needed))->toBeGreaterThan(8)
        ->and(array_values(array_diff($needed, archivePaths())))->toBe([]);
});
