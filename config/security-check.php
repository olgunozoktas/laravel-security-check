<?php

return [
    // The app's own checks: one class in this folder (and namespace) for each check, found on disk.
    'checks_path' => 'app/SecurityChecks',
    'checks_namespace' => 'App\\SecurityChecks',

    // State-changing routes that are public on purpose (a webhook, a login form): URI patterns, as Str::is() reads them.
    'public_routes' => [
        'login', 'register', 'logout', 'forgot-password', 'reset-password', 'reset-password/*', 'two-factor-challenge',
        'livewire/*', 'livewire-*/*', 'broadcasting/auth', 'sanctum/csrf-cookie', '*webhook*', 'stripe/*', 'email/verification-notification',
    ],

    // Blade output that is HTML on purpose: the text inside {!! !!}, as a regular expression.
    'safe_raw_output' => '/^(csrf_field\(\)|method_field\(.*\)|\$slot|\$attributes.*|\$__env->.*|\$component->.*)$/',

    // Server-built Alpine expressions that are code on purpose: exact expression strings (or `expression => reason` pairs)
    // or a regular expression string (same shape as `safe_raw_output`).
    'safe_alpine_expressions' => [],

    // Frontend URL sanitizer helper names allowed in Alpine `:href`/`:src`/`:action` bindings (e.g. ['safeUrl']).
    'safe_url_functions' => [],

    // Relative file path glob patterns (Str::is) whose findings are ignored.
    'ignore_paths' => [],

    // Check names or groups disabled by default for this project.
    'disabled_checks' => [],

    // Folders scanned for JS, TypeScript, React (JSX/TSX), Vue and Svelte components.
    'frontend_paths' => [
        'resources/js',
        'resources/ts',
        'resources/src',
        'resources/components',
        'resources/views',
    ],

    // Content-hash cache path used when running with `--cache`.
    'cache_path' => 'storage/framework/cache/security-check.json',
];
