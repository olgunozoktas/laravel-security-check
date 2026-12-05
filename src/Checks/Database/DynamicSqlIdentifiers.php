<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Livewire\Components;
use Olgun\SecurityCheck\Severity;
use Olgun\SecurityCheck\TaintTracker;

/** User/request input (direct or 1-hop tainted variable) passed as a SQL column, table, JSON path or sort direction. */
final class DynamicSqlIdentifiers extends DatabaseCheck implements FileCheck
{
    private const REQ = '(?:\$request->\w+\s*\(|\$request->\w+\b|request\s*\([^)]*\)|\$_(?:GET|POST|REQUEST)\s*\[)';

    private const COLUMN_CALL = '/(?:->|::)(?:orderBy|orderByDesc|groupBy|select|addSelect|pluck|where|orWhere|whereColumn|orWhereColumn|whereIn|whereNotIn|whereNull|whereNotNull|whereBetween|whereDate|having|sum|avg|min|max|latest|oldest)\s*\(\s*'.self::REQ.'/';

    private const COLUMN_VAR = '/(?:->|::)(?:orderBy|orderByDesc|groupBy|select|addSelect|pluck|where|orWhere|whereColumn|orWhereColumn|whereIn|whereNotIn|whereNull|whereNotNull|whereBetween|whereDate|having|sum|avg|min|max|latest|oldest)\s*\(\s*(\$[a-zA-Z_]\w*)/';

    private const DIRECTION_CALL = '/(?:->|::)orderBy\s*\([^,]+,\s*'.self::REQ.'/';

    private const DIRECTION_VAR = '/(?:->|::)orderBy\s*\([^,]+,\s*(\$[a-zA-Z_]\w*)/';

    private const TABLE_CALL = '/(?:DB::table|->(?:from|join|leftJoin|rightJoin|crossJoin))\s*\(\s*'.self::REQ.'/';

    private const TABLE_VAR = '/(?:DB::table|->(?:from|join|leftJoin|rightJoin|crossJoin))\s*\(\s*(\$[a-zA-Z_]\w*)/';

    private const LIVEWIRE_SORT = '/(?:->|::)(?:orderBy|orderByDesc|groupBy)\s*\(\s*\$this->(\w+)/';

    public function files(Context $context): array
    {
        return $context->files->list(['app', 'routes'], ['.php']);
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
        if (preg_match('/\$request|request\s*\(|\$_(?:GET|POST|REQUEST)|orderBy|groupBy/', $context->files->text($file)) !== 1) {
            return [];
        }
        $masked = $context->files->phpLines($file);
        $raw = $context->files->lines($file);
        $taint = $context->files->phpTaint($file);
        $out = [];

        foreach ($masked as $i => $line) {
            $ln = $i + 1;
            $active = $taint[$i] ?? [];

            if (preg_match(self::TABLE_CALL, $line) === 1
                || (preg_match(self::TABLE_VAR, $line, $tm) === 1 && isset($active[$tm[1]]))) {
                $out[] = $this->finding(
                    Severity::High,
                    'Request input is passed as a SQL table name: parameter bindings do not protect table identifiers.',
                    'Map user input through an explicit allow-list (match / in_array) before passing a table name to DB::table() or join().',
                    $file,
                    $ln,
                    $raw[$i] ?? $line,
                );

                continue;
            }
            if (preg_match(self::COLUMN_CALL, $line) === 1
                || preg_match(self::DIRECTION_CALL, $line) === 1
                || (preg_match(self::COLUMN_VAR, $line, $cm) === 1 && isset($active[$cm[1]]))
                || (preg_match(self::DIRECTION_VAR, $line, $dm) === 1 && isset($active[$dm[1]]))) {
                $out[] = $this->finding(
                    Severity::High,
                    'Request input is passed as a SQL column name or sort direction: PDO bindings protect values, not identifiers (including JSON -> selectors).',
                    'Validate against an explicit allow-list: $column = match ($request->input(\'sort\')) { \'name\' => \'name\', default => \'created_at\' };',
                    $file,
                    $ln,
                    $raw[$i] ?? $line,
                );

                continue;
            }
            if (preg_match(self::LIVEWIRE_SORT, $line, $m) === 1 && $this->browserWritable($context, $file, $m[1])) {
                $window = implode("\n", array_slice($masked, max(0, $i - 12), 16));
                if (preg_match('/in_array\s*\(|match\s*\(|Rule::in|allowed/i', $window) !== 1) {
                    $out[] = $this->finding(
                        Severity::Medium,
                        "Livewire property \$this->{$m[1]} is passed as a SQL sort/group identifier with no allow-list nearby: browsers can tamper with public properties.",
                        'Map the property through an allow-list array or match() expression before calling orderBy()/groupBy().',
                        $file,
                        $ln,
                        $raw[$i] ?? $line,
                    );
                }
            }
        }

        return $out;
    }

    /**
     * Can the browser set $this->$property? Only in a Livewire component (or a trait or base class that one uses), and
     * only when the property is public, not readonly and not #[Locked]. A property declared in another file (a parent
     * class, a trait) is not visible here: it counts as writable, the safe side.
     */
    private function browserWritable(Context $context, string $file, string $property): bool
    {
        $text = $context->files->phpText($file);
        $livewire = Components::isComponentFile($context, $file)
            || preg_match('/^\s*trait\s+\w+/m', $text) === 1
            || preg_match('/\bextends\s+\\\\?[\w\\\\]*Component\b/', $text) === 1
            || preg_match('#^app/(?:Http/)?Livewire/#', $file) === 1;
        if (! $livewire || preg_match('/\breadonly\s+(?:final\s+|abstract\s+)?class\b/', $text) === 1) {
            return false;
        }
        $declaration = '/((?:#\[[^\]]*\]\s*)*)\b(public|protected|private)\s+((?:(?:static|readonly)\s+)*)(?:\??[\w\\\\|]+\s+)?\$'.preg_quote($property, '/').'\b/';
        if (preg_match($declaration, $text, $d) !== 1) {
            return true;
        }

        return $d[2] === 'public' && ! str_contains($d[3], 'readonly') && preg_match('/#\[\s*(?:\\\\?Livewire\\\\Attributes\\\\)?Locked\b/', $d[1]) !== 1;
    }
}
