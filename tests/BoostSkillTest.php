<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Console\SecurityCheckCommand;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Runner;
use Symfony\Component\Yaml\Yaml;

// The Boost skill tells agents how to use the package: each option, key, count and example in it must stay true.

function boostSkill(): string
{
    return (string) file_get_contents(__DIR__.'/../resources/boost/skills/laravel-security-check/SKILL.md');
}

it('has the frontmatter that Laravel Boost needs: name and description', function () {
    expect(preg_match('/\A---\n(.*?)\n---\n/s', boostSkill(), $m))->toBe(1);
    $front = Yaml::parse($m[1]);
    expect($front['name'])->toBe('laravel-security-check')
        ->and($front['description'])->toBeString()->toContain('security:check')
        ->and(strlen($front['description']))->toBeLessThan(1024);
});

it('names only options that security:check has', function () {
    $definition = app(SecurityCheckCommand::class)->getDefinition();
    // Lines of other commands (composer, vendor:publish, git) have their own options.
    $own = implode("\n", preg_grep('/composer require|vendor:publish|git fetch/', explode("\n", boostSkill()), PREG_GREP_INVERT));
    preg_match_all('/(?<![\w-])--([a-z][a-z-]+)/', $own, $m);
    $options = array_values(array_unique($m[1]));
    expect($options)->toContain('diff', 'staged', 'baseline', 'generate-baseline', 'explain', 'fail-on');
    foreach ($options as $option) {
        expect($definition->hasOption($option))->toBeTrue("--$option is not an option of security:check");
    }
    preg_match_all('/--format=([a-z]+)/', boostSkill(), $f);
    foreach (array_unique($f[1]) as $format) {
        expect($definition->getOption('format')->getDescription())->toContain($format);
    }
});

it('names only config keys that config/security-check.php has, and each key that it has', function () {
    $config = require __DIR__.'/../config/security-check.php';
    preg_match_all('/^\| `([a-z_]+)`(?: \/ `([a-z_]+)`)? \|/m', boostSkill(), $m);
    $keys = array_values(array_filter([...$m[1], ...$m[2]]));
    sort($keys);
    $real = array_keys($config);
    sort($real);
    expect($keys)->toBe($real);
});

it('states the number of checks that --strict raises', function () {
    $elevated = (new ReflectionClassConstant(Runner::class, 'STRICT_ELEVATED'))->getValue();
    expect(boostSkill())->toContain('`--strict` raises '.count($elevated).' of these checks');
});

it('gives an example check that the registry runs: one finding for the call, none for a comment', function () {
    expect(preg_match('/```php\n(namespace App\\\\SecurityChecks;.*?)```/s', boostSkill(), $m))->toBe(1);
    $code = str_replace('namespace App\\SecurityChecks;', 'namespace App\\SecurityChecks\\BoostSkillExample;', $m[1]);
    // eval() runs only the example block of this repository's own SKILL.md, in a test: no outside input reaches it.
    if (! class_exists('App\\SecurityChecks\\BoostSkillExample\\NoDirectStripeCharge')) {
        eval($code);
    }
    makeApp([
        'app/Http/Controllers/PayController.php' => "<?php\nclass PayController {\n    public function pay() {\n        \$stripe->charges->create(['amount' => 100]);\n        // \$stripe->charges->create(['amount' => 1]);\n    }\n}\n",
        'app/Http/Controllers/HomeController.php' => "<?php\nclass HomeController {}\n",
    ]);
    $check = new App\SecurityChecks\BoostSkillExample\NoDirectStripeCharge();
    $findings = $check->run(new Context(app()));
    expect(array_map(static fn ($f): array => [$f->check, $f->severity->value, $f->file, $f->line], $findings))
        ->toBe([['no-direct-stripe-charge', 'medium', 'app/Http/Controllers/PayController.php', 4]]);
});
