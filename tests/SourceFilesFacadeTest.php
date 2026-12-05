<?php

declare(strict_types=1);

use Olgun\SecurityCheck\SourceFiles;
use Olgun\SecurityCheck\SourceGrep;
use Olgun\SecurityCheck\SourceViews;

/** @return array<string, string> each public method (not the constructor) => its signature */
function publicSignatures(string $class): array
{
    $out = [];
    foreach ((new ReflectionClass($class))->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
        if ($method->isConstructor() || $method->getDeclaringClass()->getName() !== $class) {
            continue;
        }
        $params = array_map(static fn (ReflectionParameter $p): string => trim(($p->getType() ?? '').' $'.$p->getName()
            .($p->isDefaultValueAvailable() ? ' = '.var_export($p->getDefaultValue(), true) : '')), $method->getParameters());
        $out[$method->getName()] = '('.implode(', ', $params).'): '.$method->getReturnType();
    }
    ksort($out);

    return $out;
}

it('reaches every public method of SourceViews and SourceGrep through SourceFiles with the same signature', function () {
    $parts = publicSignatures(SourceViews::class) + publicSignatures(SourceGrep::class);
    ksort($parts);
    expect(array_intersect_key(publicSignatures(SourceViews::class), publicSignatures(SourceGrep::class)))->toBe([]);

    $facade = publicSignatures(SourceFiles::class);
    expect(array_intersect_key($facade, $parts))->toBe($parts);

    // What stays in SourceFiles itself: the file list of a scan.
    expect(array_keys(array_diff_key($facade, $parts)))->toBe(['exists', 'isFiltered', 'largeCount', 'list', 'listAll']);
});

it('gives the same views and matches through SourceFiles as SourceViews and SourceGrep give', function () {
    $dir = makeApp([
        'app/A.php' => "<?php\n// \$secret = env('X');\n\$a = \"x\"; \$out = `ls \$dir`;\n\$b = env('APP_KEY');\n",
        'resources/views/a.blade.php' => "{{-- @php echo 1 @endphp --}}\n<form method=\"POST\">\n",
        'resources/js/a.js' => "// eval(x)\neval(y);\n",
    ]);
    $files = new SourceFiles($dir);
    $views = new SourceViews($dir);
    $grep = new SourceGrep($views);

    foreach (['phpText', 'phpCodeText', 'phpLines', 'phpCodeLines', 'phpBacktickLines', 'phpTaint', 'commentsByLine', 'lines', 'text', 'sha1'] as $view) {
        expect($files->{$view}('app/A.php'))->toBe($views->{$view}('app/A.php'));
    }
    expect($files->line('app/A.php', 4))->toBe($views->line('app/A.php', 4))->toBe("\$b = env('APP_KEY');");
    expect($files->bladeText('resources/views/a.blade.php'))->toBe($views->bladeText('resources/views/a.blade.php'));
    expect($files->bladeLines('resources/views/a.blade.php'))->toBe($views->bladeLines('resources/views/a.blade.php'));
    expect($files->jsText('resources/js/a.js'))->toBe($views->jsText('resources/js/a.js'));
    expect($files->jsLines('resources/js/a.js'))->toBe($views->jsLines('resources/js/a.js'));

    expect($files->grepPhp(['app/A.php'], '/env\(/'))->toBe($grep->grepPhp(['app/A.php'], '/env\(/'))->toHaveCount(1);
    expect($files->grepPhp(['app/A.php'], '/x/', true))->toBe($grep->grepPhp(['app/A.php'], '/x/', true));
    expect($files->grep(['app/A.php'], '/env\(/'))->toBe($grep->grep(['app/A.php'], '/env\(/'))->toHaveCount(2);
    expect($files->grepBlade(['resources/views/a.blade.php'], '/@php|form/'))->toBe([['resources/views/a.blade.php', 2, '<form method="POST">']]);
    expect($files->grepJs(['resources/js/a.js'], '/eval/'))->toBe([['resources/js/a.js', 2, 'eval(y);']]);

    $files->markSeen('app/B.php');
    expect($files->count())->toBe(4);
});
