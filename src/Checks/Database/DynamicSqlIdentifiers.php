<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** User/request input passed as a SQL column, table, JSON path or sort direction: bindings protect values, never identifiers. */
final class DynamicSqlIdentifiers extends DatabaseCheck
{
    private const REQ = '(?:\$request->\w+\s*\(|\$request->\w+\b|request\s*\([^)]*\)|\$_(?:GET|POST|REQUEST)\s*\[)';

    private const COLUMN_CALL = '/(?:->|::)(?:orderBy|orderByDesc|groupBy|select|addSelect|pluck|where|orWhere|whereColumn|orWhereColumn|whereIn|whereNotIn|whereNull|whereNotNull|whereBetween|whereDate|having|sum|avg|min|max|latest|oldest)\s*\(\s*'.self::REQ.'/';

    private const DIRECTION_CALL = '/(?:->|::)orderBy\s*\([^,]+,\s*'.self::REQ.'/';

    private const TABLE_CALL = '/(?:DB::table|->(?:from|join|leftJoin|rightJoin|crossJoin))\s*\(\s*'.self::REQ.'/';

    private const LIVEWIRE_SORT = '/(?:->|::)(?:orderBy|orderByDesc|groupBy)\s*\(\s*\$this->(\w+)/';

    public function run(Context $context): array
    {
        $out = [];
        $files = $context->files->list(['app', 'routes'], ['.php']);

        foreach ($files as $file) {
            if (preg_match('/\$request|request\s*\(|\$_(?:GET|POST|REQUEST)|orderBy|groupBy/', $context->files->text($file)) !== 1) {
                continue;
            }
            $masked = $context->files->phpLines($file);
            $raw = $context->files->lines($file);

            foreach ($masked as $i => $line) {
                $ln = $i + 1;
                if (preg_match(self::TABLE_CALL, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'Request input is passed directly as a SQL table name: parameter bindings do not protect table identifiers.',
                        'Map user input through an explicit allow-list (match / in_array) before passing a table name to DB::table() or join().',
                        $file,
                        $ln,
                        $raw[$i] ?? $line,
                    );

                    continue;
                }
                if (preg_match(self::COLUMN_CALL, $line) === 1 || preg_match(self::DIRECTION_CALL, $line) === 1) {
                    $out[] = $this->finding(
                        Severity::High,
                        'Request input is passed directly as a SQL column name or sort direction: PDO bindings protect values, not identifiers (including JSON -> selectors).',
                        'Validate against an explicit allow-list: $column = match ($request->input(\'sort\')) { \'name\' => \'name\', default => \'created_at\' };',
                        $file,
                        $ln,
                        $raw[$i] ?? $line,
                    );

                    continue;
                }
                if (preg_match(self::LIVEWIRE_SORT, $line, $m) === 1) {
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
        }

        return $out;
    }
}
