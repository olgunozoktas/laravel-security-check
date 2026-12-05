# Development packages: Pest 5 allowed next to Pest 4; local vendor on Laravel 13.45.0, Testbench 11.3.1, Pest 5.3.7

Date: 2026-12-05 06:42 +0200. Agent: claude.

- **What changed:** `composer.json` `require-dev` allows `pestphp/pest: ^4.0|^5.0` (was `^4.0`). With PHP 8.4, `composer update` gives laravel/framework v13.45.0, orchestra/testbench v11.3.1, pestphp/pest v5.3.7 and phpunit/phpunit 13.4.7. PHP 8.3 and Laravel 12 resolve Pest 4, because Pest 5 needs PHP 8.4 and Symfony 8. `composer.lock` is not tracked (a library).
- **The command:** `composer update laravel/framework pestphp/pest orchestra/testbench --with-all-dependencies`, then `vendor/bin/pest`.
- **When to run it:** after you pull this change, to move a local `vendor/` to the same versions.
- **What it must never do:** never change the package's `require` section for a development tool; never drop the `^4.0` part while the package supports PHP 8.3 or Laravel 12.
