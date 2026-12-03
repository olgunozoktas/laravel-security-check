<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Database;

use Olgun\SecurityCheck\BaseCheck;

/** Template Method base for database security checks (`database` group). */
abstract class DatabaseCheck extends BaseCheck
{
    public function group(): string { return 'database'; }
}
