<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Code;

use Olgun\SecurityCheck\BaseFileCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** A model that accepts every field, or the whole request written into a model: a user can set is_admin, user_id, price. */
final class MassAssignment extends BaseFileCheck
{
    public function group(): string { return 'code'; }

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
    }

    public function checkFile(string $file, Context $context): array
    {
        $rawText = $context->files->text($file);
        if (! str_contains($rawText, 'guarded') && ! str_contains($rawText, 'unguard') && ! str_contains($rawText, '$request')) {
            return [];
        }
        $out = [];
        foreach ($context->files->grepPhp([$file], '/\$guarded\s*=\s*\[\s*\]/', true) as [, $line, $code]) {
            $out[] = $this->finding(Severity::Low, 'The model guards no field ($guarded = []): create() and update() accept every column that they are given.', 'List the fields in $fillable (laravel-best-practices: never $guarded = [] on a model that accepts user input), and write only validated fields into it.', $file, $line, $code);
        }
        foreach ($context->files->grepPhp([$file], '/Model::unguard\(\)|::unguard\(\)/', true) as [, $line, $code]) {
            $out[] = $this->finding(Severity::Medium, 'Model::unguard() turns off mass-assignment protection for every model.', 'Remove it from application code (a seeder may keep it inside Model::unguarded(fn () => ...)).', $file, $line, $code);
        }
        foreach ($context->files->grepPhp([$file], '/(?:::create|->update|->fill|->forceFill|::forceCreate|->updateOrCreate|::updateOrCreate)\(\s*(?:\[\s*\.\.\.)?\s*\$request->(?:all|input)\(\s*\)/', true) as [, $line, $code]) {
            $out[] = $this->finding(Severity::Medium, 'The whole request is written into a model: a user can add any field to the request.', 'Write only validated fields: $model->update($request->validated()) or $request->only([...]).', $file, $line, $code);
        }

        return $out;
    }
}
