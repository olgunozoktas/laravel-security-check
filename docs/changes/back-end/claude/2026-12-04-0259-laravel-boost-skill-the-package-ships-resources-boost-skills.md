# Laravel Boost skill: the package ships resources/boost/skills/laravel-security-check/SKILL.md

Date: 2026-12-04 02:59 +0300. Agent: claude.

- **What changed:** the package ships an AI agent skill at
  `resources/boost/skills/laravel-security-check/SKILL.md`. Laravel Boost (`php artisan boost:install`,
  `boost:update`) copies it into each app that requires the package directly. It says when to run the scan, the
  options, the exit codes, the triage loop, inline ignores, the baseline, CI, the config keys and custom checks.
  `tests/BoostSkillTest.php` keeps the text true to the code: each option is a real option, each config key is in
  `config/security-check.php`, the strict count matches `Runner`, and the example check uses real methods. README
  section "AI agents (Laravel Boost skill)"; composer.json description and README counts corrected (104 checks, 17
  strict).
- **The command:** in an app: `php artisan boost:update`; in the package: `vendor/bin/pest tests/BoostSkillTest.php`.
- **When to run it:** run the test file after each change to the skill, a command option, a config key, the strict
  list or a base class method that the skill names.
- **What it must never do:** name an option, a format, a config key or a method that the code does not have; hold an
  app name, a private path or a private finding (the repository is public).
