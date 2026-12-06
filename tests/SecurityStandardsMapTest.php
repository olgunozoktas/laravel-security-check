<?php

declare(strict_types=1);

use Olgun\SecurityCheck\CheckRegistry;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\SecurityStandards;

/** CommandTest proves that each check has an entry. This file proves the other direction: no entry is left over. */
it('has a SecurityStandards entry only for a discovered check or for a finding that IgnoreFilter makes', function () {
    makeApp([]);
    $checks = array_map(static fn ($c): string => $c->name(), (new CheckRegistry())->all(new Context(app())));
    preg_match_all("/'(inline-ignore-[a-z-]+)'/", (string) file_get_contents(__DIR__.'/../src/IgnoreFilter.php'), $m);
    $known = array_unique([...$checks, ...$m[1]]);
    sort($known);

    $map = array_keys((new ReflectionClassConstant(SecurityStandards::class, 'MAP'))->getValue());
    sort($map);

    expect($m[1])->not->toBe([])
        ->and($map)->toBe($known);
});

it('gives the MITRE page of a CWE, also for a lower-case id', function () {
    expect(SecurityStandards::cweUrl('CWE-89'))->toBe('https://cwe.mitre.org/data/definitions/89.html')
        ->and(SecurityStandards::cweUrl('cwe-79'))->toBe('https://cwe.mitre.org/data/definitions/79.html')
        ->and(SecurityStandards::cwe('no-such-check'))->toBeNull()
        ->and(SecurityStandards::owasp('no-such-check'))->toBeNull();
});
