<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\FileCheck;
use Olgun\SecurityCheck\Severity;

/** Non-atomic read-modify-write on financial or quota columns (balance, credits, wallet, stock) outside DB::transaction() / lockForUpdate() enables race-condition double spends. */
final class AtomicBalanceMutation extends DatabaseCheck implements FileCheck
{
    private const COLS = '(?:balance|credits|credit_balance|wallet_balance|quota|stock|inventory)';

    private const READ_MODIFY = '/->'.self::COLS.'\s*(?:\+=|-=|=\s*[^;\n]*->'.self::COLS.')/i';

    public function files(Context $context): array
    {
        return $context->files->list(['app'], ['.php']);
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
        if (preg_match('/'.self::COLS.'/i', $context->files->text($file)) !== 1) {
            return [];
        }
        $text = $context->files->phpText($file);
        if (preg_match('/lockForUpdate\s*\(|sharedLock\s*\(|Cache::lock\s*\(/', $text) === 1) {
            return [];
        }

        $lines = $context->files->phpLines($file);
        $rawLines = $context->files->lines($file);
        $out = [];

        foreach ($lines as $i => $line) {
            if (preg_match(self::READ_MODIFY, $line) !== 1) {
                continue;
            }
            $window = implode("\n", array_slice($lines, max(0, $i - 15), 25));
            if (preg_match('/DB::transaction\s*\(|lockForUpdate\s*\(|Cache::lock\s*\(/', $window) === 1) {
                continue;
            }
            $out[] = $this->finding(
                Severity::Medium,
                'Non-atomic read-modify-write on a balance/credits/stock/quota column without DB::transaction() and lockForUpdate(): concurrent requests can cause double-spend or oversell race conditions.',
                'Wrap the update in DB::transaction() using ->lockForUpdate(), or use an atomic conditional query (where(\'balance\', \'>=\', $amount)->decrement(\'balance\', $amount)).',
                $file,
                $i + 1,
                $rawLines[$i] ?? $line,
            );
        }

        return $out;
    }
}
