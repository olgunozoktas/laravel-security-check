<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Livewire;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Livewire\Components;

/**
 * Template Method base for single-file Livewire component checks.
 *
 * Participates in CheckRegistry's single-pass Visitor loop and ResultCache so unchanged files skip component parsing.
 */
abstract class LivewireFileCheck extends LivewireCheck implements FileCheck
{
    public function files(Context $context): array
    {
        return $context->files->list(['app', 'resources/views'], ['.php']);
    }

    public function run(Context $context): array
    {
        $out = [];
        foreach ($this->files($context) as $file) {
            array_push($out, ...$this->checkFile($file, $context));
        }

        return $out;
    }

    public function checkFile(string $file, Context $context): array
    {
        if (! Components::isComponentFile($context, $file)) {
            return [];
        }

        return $this->checkComponent($file, $context);
    }

    /** @return list<\Olgun\SecurityCheck\Finding> */
    abstract protected function checkComponent(string $file, Context $context): array;
}
