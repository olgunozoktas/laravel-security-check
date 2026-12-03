<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Checks\Code\CommandInjection;
use Olgun\SecurityCheck\Checks\Code\WeakCryptography;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\JsLexer;
use Olgun\SecurityCheck\Runner;
use Olgun\SecurityCheck\SourceFiles;
use Olgun\SecurityCheck\SourceMasker;
use Olgun\SecurityCheck\SourceTree;

it('gives both PHP views and the backtick lines from one tokenizer pass', function () {
    $source = "<?php\n"
        ."// a comment with `ls \$x` in it\n"
        ."\$a = 'secret value'; # hash comment\n"
        ."/* block\n   comment */ \$b = \"keep {\$a}\";\n"
        ."\$c = <<<'NOW'\nnowdoc body\nNOW;\n"
        ."\$d = <<<HERE\nheredoc \$a body\nHERE;\n"
        ."\$e = b'binary';\n"
        ."\$out = `ls\n  \$dir`;\n"
        ."\$plain = `uptime`;\n"
        ."\$next =\n`ls \$y`;\n";

    [$comments, $code, $backticks] = SourceMasker::scanPhp($source);

    expect(strlen($comments))->toBe(strlen($source))
        ->and(strlen($code))->toBe(strlen($source))
        ->and(substr_count($comments, "\n"))->toBe(substr_count($source, "\n"))
        ->and($comments)->not->toContain('a comment')
        ->and($comments)->not->toContain('hash comment')
        ->and($comments)->not->toContain('block')
        ->and($comments)->toContain("'secret value'")
        ->and($comments)->toContain('nowdoc body')
        ->and($code)->not->toContain('secret value')
        ->and($code)->toContain("\$a = '            ';")
        ->and($code)->not->toContain('nowdoc body')
        ->and($code)->toContain('heredoc $a body')
        ->and($code)->toContain('"keep {$a}"')
        ->and($code)->toContain("b'      '")
        ->and($backticks)->toBe([13, 17]);
});

it('returns a file without a PHP open tag as it is from scanPhp', function () {
    expect(SourceMasker::scanPhp("plain `ls \$x` // text"))->toBe(["plain `ls \$x` // text", "plain `ls \$x` // text", []]);
});

it('fills the PHP views of SourceFiles from one pass and keeps the no-comment fast path', function () {
    $dir = makeApp([
        'app/NoComment.php' => "<?php\n\$x = 'a';\n",
        'app/Shell.php' => "<?php\n/** `docs` only */\n\$r = `cat \$file`;\n",
    ]);
    $files = new SourceFiles($dir);

    expect($files->phpText('app/NoComment.php'))->toBe("<?php\n\$x = 'a';\n")
        ->and($files->phpCodeText('app/NoComment.php'))->toBe("<?php\n\$x = ' ';\n")
        ->and($files->phpBacktickLines('app/NoComment.php'))->toBe([])
        ->and($files->phpBacktickLines('app/Shell.php'))->toBe([3])
        ->and($files->phpText('app/Shell.php'))->toBe(SourceMasker::stripPhpComments((string) file_get_contents("$dir/app/Shell.php")))
        ->and($files->phpCodeText('app/Shell.php'))->toBe(SourceMasker::stripPhpCommentsAndStrings((string) file_get_contents("$dir/app/Shell.php")));
});

it('serves a folder inside a walked root from that walk, with the same list as a direct walk', function () {
    $dir = makeApp([
        'app/Models/User.php' => '<?php',
        'app/Providers/AppServiceProvider.php' => '<?php',
        'app/Providers/Filament/AdminPanelProvider.php' => '<?php',
        'app/Providers/notes.txt' => 'x',
        'app/Providers/node_modules/skip.php' => '<?php',
    ]);
    $cached = new SourceFiles($dir);
    $cached->list(['app'], ['.php']);
    $fromWalk = $cached->list(['app/Providers'], ['.php']);
    $direct = (new SourceFiles($dir))->list(['app/Providers'], ['.php']);

    expect($fromWalk)->toBe(['app/Providers/AppServiceProvider.php', 'app/Providers/Filament/AdminPanelProvider.php'])
        ->and($fromWalk)->toBe($direct);

    $tree = new SourceTree($dir);
    $tree->files('app');
    $tree->files('app/Providers');
    $tree->files('app/Providers/Filament');
    expect($tree->diskWalks())->toBe(1);
});

it('walks a folder on its own when the root walk skipped it or did not enter it', function () {
    // A read-only fixture: app/Linked is a symbolic link to ../outside; public/build and bootstrap/cache are skipped.
    $tree = new SourceTree(__DIR__.'/Fixtures/SourceTree');
    $root = array_column($tree->files(''), 0);
    $build = array_column($tree->files('public/build'), 0);
    $app = array_column($tree->files('app'), 0);
    $linked = array_column($tree->files('app/Linked'), 0);
    $cache = array_column($tree->files('bootstrap/cache'), 0);
    sort($root);

    expect($root)->toBe(['app/Models/User.php', 'outside/Linked.php'])
        ->and($build)->toBe(['public/build/app.js'])
        ->and($app)->toBe(['app/Models/User.php'])
        ->and($linked)->toBe(['app/Linked/Linked.php'])
        ->and($cache)->toBe(['bootstrap/cache/packages.php'])
        ->and($tree->diskWalks())->toBe(4);
});

it('skips a file whose only backtick is in a comment, and still finds a call with a comment before its parenthesis', function () {
    $findings = check(CommandInjection::class, [
        'app/Docs.php' => "<?php\n/** Run `make` first. */\nfunction build(\$target) { return \$target; }\n",
        'app/Gap.php' => "<?php\nfunction run(\$request) {\n    \$cmd = \$request->input('cmd');\n    exec/* why */(\"ls \$cmd\");\n}\n",
        'app/Tick.php' => "<?php\n\$out = `ls \$dir`;\n",
    ]);

    expect($findings)->toBe([
        ['high', 'app/Gap.php', 4],
        ['high', 'app/Tick.php', 2],
    ]);
});

it('keeps every weak-cryptography rule behind its gate, also with a comment inside the expression', function () {
    $findings = check(WeakCryptography::class, [
        'app/Hash.php' => "<?php\n\$h = md5(\$password);\n",
        'app/Random.php' => "<?php\n\$token = rand/* old */(1000, 9999);\n",
        'app/Cipher.php' => "<?php\nopenssl_encrypt(\$data, 'des-ede3', \$key);\n",
        'app/Loose.php' => "<?php\nif (\$token /* user */ == \$input) {}\n",
        'app/Timing.php' => "<?php\nif (\$signature /* hdr */ === \$header) {}\n",
        'app/Plain.php' => "<?php\n\$total = \$price * 2;\n",
    ]);

    expect($findings)->toBe([
        ['high', 'app/Cipher.php', 2],
        ['high', 'app/Hash.php', 2],
        ['high', 'app/Loose.php', 2],
        ['high', 'app/Random.php', 2],
        ['medium', 'app/Timing.php', 2],
    ]);
});

it('keeps the regex-start state of the JS lexer across a plain run', function (string $source, string $expected, array $comments) {
    [$out, $byLine] = JsLexer::lex($source);

    expect($out)->toBe($expected)
        ->and(array_map('trim', $byLine))->toBe($comments);
})->with([
    'regex after return and a space' => ["if (ok) return /\"/.test(s) // c\n", "if (ok) return /\"/.test(s)     \n", [1 => '// c']],
    'division after a name' => ["x = total / count; // c\n", "x = total / count;     \n", [1 => '// c']],
    'division after a number' => ["n = 10 /'/ + \"a\" // c\n", "n = 10 /'/ + \"a\" // c\n", []],
    'regex after a keyword that follows digits' => ["n = 1return /'/ + 1 // c\n", "n = 1return /'/ + 1     \n", [1 => '// c']],
    'regex after an operator' => ["a = b || /'/.test(c) // c\n", "a = b || /'/.test(c)     \n", [1 => '// c']],
    'protocol slashes stay' => ["u = 'x' + http://host\n", "u = 'x' + http://host\n", []],
    'template expression' => ["t = `a\${ b /* c */ }d` // e\n", "t = `a\${ b         }d`     \n", [1 => '/* c */ // e']],
    'lines after a block comment' => ["/* one\ntwo */ x = 1 // three\n", "      \n       x = 1         \n", [1 => '/* one', 2 => 'two */ // three']],
]);

it('turns the PCRE JIT on for the scan and restores the old ini value after it', function () {
    makeApp(['app/Plain.php' => "<?php\n"]);
    $before = ini_get('pcre.jit');
    ini_set('pcre.jit', '0');
    try {
        $old = Runner::enablePcreJit();
        expect($old)->toBe('0')->and(ini_get('pcre.jit'))->toBe('1');
        expect(Runner::enablePcreJit())->toBeFalse();

        ini_set('pcre.jit', '0');
        (new Runner())->run(new Context(app()), ['weak-cryptography']);
        expect(ini_get('pcre.jit'))->toBe('0');
    } finally {
        ini_set('pcre.jit', (string) $before);
    }
})->skip(! defined('PCRE_JIT_SUPPORT') || PCRE_JIT_SUPPORT !== true, 'this PHP has no PCRE JIT');

it('changes the cache fingerprint when the code of an app check changes', function () {
    $dir = makeApp(['app/SecurityChecks/MyCheck.php' => "<?php\n// one\n"]);
    $first = (new Context(app()))->cacheFingerprint();
    expect((new Context(app()))->cacheFingerprint())->toBe($first);

    file_put_contents("$dir/app/SecurityChecks/MyCheck.php", "<?php\n// two\n");
    $second = (new Context(app()))->cacheFingerprint();

    expect($second)->not->toBe($first)
        ->and(Context::codeFingerprint(dirname(__DIR__).'/src'))->not->toBe('')
        ->and(Context::codeFingerprint("$dir/missing"))->toBe('');
});
