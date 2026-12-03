<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** Strict mode: verifies Model::shouldBeStrict()/preventSilentlyDiscardingAttributes() and Relation::enforceMorphMap(). */
final class EloquentStrictMode extends DatabaseCheck
{
    public function applies(Context $context): bool
    {
        return $context->strict;
    }

    public function run(Context $context): array
    {
        // listAll(): under --diff the strict call may sit in an unchanged provider.
        $providers = $context->files->listAll(['app/Providers'], ['.php']);
        if ($providers === []) {
            return [];
        }

        $hasStrict = false;
        $hasMorphMap = false;
        foreach ($providers as $file) {
            $text = $context->files->phpText($file);
            if (preg_match('/Model::(?:shouldBeStrict|preventSilentlyDiscardingAttributes)\s*\(/', $text) === 1) {
                $hasStrict = true;
            }
            if (preg_match('/Relation::(?:enforceMorphMap|morphMap)\s*\(/', $text) === 1) {
                $hasMorphMap = true;
            }
        }

        $out = [];
        if (! $hasStrict) {
            $out[] = $this->finding(
                Severity::Low,
                'No Model::shouldBeStrict() or Model::preventSilentlyDiscardingAttributes() found in app/Providers/: unexpected mass-assignment attributes fail silently instead of raising exceptions in dev/test.',
                'Call Model::shouldBeStrict(! $this->app->isProduction()) in AppServiceProvider::boot().',
                'app/Providers/AppServiceProvider.php',
            );
        }
        if (! $hasMorphMap) {
            $out[] = $this->finding(
                Severity::Low,
                'No Relation::enforceMorphMap() found in app/Providers/: polymorphic columns and Livewire snapshots expose internal PHP model class names.',
                'Register Relation::enforceMorphMap([...]) in AppServiceProvider::boot().',
                'app/Providers/AppServiceProvider.php',
            );
        }

        return $out;
    }
}
