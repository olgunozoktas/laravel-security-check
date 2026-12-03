<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Checks\Database;
use Olgun\SecurityCheck\Context;

it('reports unsafe database connection configurations and accepts hardened production configs', function () {
    $dir = makeApp([]);
    app()['env'] = 'production';
    $multiKey = defined('PDO::MYSQL_ATTR_MULTI_STATEMENTS') ? constant('PDO::MYSQL_ATTR_MULTI_STATEMENTS') : 1013;
    $infileKey = defined('PDO::MYSQL_ATTR_LOCAL_INFILE') ? constant('PDO::MYSQL_ATTR_LOCAL_INFILE') : 1001;
    $sslCaKey = defined('PDO::MYSQL_ATTR_SSL_CA') ? constant('PDO::MYSQL_ATTR_SSL_CA') : 1009;

    config([
        'database.default' => 'mysql',
        'database.connections' => [
            'sqlite' => ['driver' => 'sqlite', 'database' => $dir.'/public/app.sqlite'],
            'mysql' => [
                'driver' => 'mysql',
                'host' => 'db.example.com',
                'username' => 'root',
                'password' => '',
                'strict' => false,
                'options' => [
                    PDO::ATTR_EMULATE_PREPARES => true,
                    $multiKey => true,
                    $infileKey => true,
                ],
            ],
        ],
    ]);

    $check = app(Database\DatabaseConfigHardening::class);
    $found = array_map(static fn ($f): string => $f->severity->value, $check->run(new Context(app())));
    // sqlite in public (high) + emulate (high) + multi (high) + infile (high) + strict false (low) + empty pw (high) + root (medium) + no TLS (medium)
    expect($found)->toBe(['high', 'high', 'high', 'high', 'low', 'high', 'medium', 'medium']);

    config([
        'database.default' => 'mysql',
        'database.connections' => [
            'sqlite' => ['driver' => 'sqlite', 'database' => $dir.'/database/database.sqlite'],
            'mysql' => [
                'driver' => 'mysql',
                'host' => 'db.example.com',
                'username' => 'app_writer',
                'password' => 'strong-secret-pw',
                'strict' => true,
                'options' => [
                    PDO::ATTR_EMULATE_PREPARES => false,
                    $sslCaKey => '/etc/ssl/certs/ca-certificates.crt',
                ],
            ],
        ],
    ]);
    expect($check->run(new Context(app())))->toBe([]);
});

it('reports request-controlled SQL column, table and direction identifiers and accepts allow-listed columns', function () {
    $bad = "<?php\n"
        ."DB::table(\$request->input('table'))->get();\n"
        ."Post::orderBy(\$request->input('sort'), 'desc')->get();\n"
        ."Post::orderBy('created_at', \$request->input('dir'))->get();\n"
        ."Post::where(\$request->input('col'), 'x')->get();\n"
        ."Post::orderBy(\$this->sortField)->get();\n";
    $good = "<?php\n"
        ."\$col = match (\$request->input('sort')) { 'title' => 'title', default => 'created_at' };\n"
        ."Post::orderBy(\$col, 'desc')->get();\n"
        ."if (in_array(\$this->sortField, ['title', 'created_at'], true)) { Post::orderBy(\$this->sortField)->get(); }\n"
        ."\$colour = AccentColour::from(request()->cookie('accent'));\n";

    expect(severities(check(Database\DynamicSqlIdentifiers::class, ['app/Http/C.php' => $bad])))
        ->toBe(['high', 'high', 'high', 'high', 'medium']);
    expect(check(Database\DynamicSqlIdentifiers::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports dangerous runtime DB operations and accepts safe queries', function () {
    $bad = "<?php\n"
        ."DB::unprepared('DELETE FROM logs WHERE id = ' . \$id);\n"
        ."Schema::disableForeignKeyConstraints();\n"
        ."Order::withoutGlobalScopes()->find(\$request->id);\n"
        ."Order::where('id', 1)->ddRawSql();\n"
        ."DB::enableQueryLog();\n";
    $good = "<?php\n"
        ."// DB::unprepared(\$x);\n"
        ."DB::statement('DELETE FROM logs WHERE id = ?', [\$id]);\n"
        ."Order::where('tenant_id', \$tenantId)->find(\$id);\n";

    expect(severities(check(Database\UnsafeDbOperations::class, ['app/Http/C.php' => $bad])))
        ->toBe(['high', 'medium', 'medium', 'medium', 'low']);
    expect(check(Database\UnsafeDbOperations::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports privileged $fillable columns, makeVisible() on secrets and plain secret casts', function () {
    $model = "<?php\nuse Illuminate\\Database\\Eloquent\\Model;\nclass User extends Model {\n"
        ."    protected \$fillable = ['name', 'email', 'password', 'is_admin', 'balance'];\n"
        ."    protected \$casts = ['api_secret' => 'string'];\n"
        ."}\n";
    $controller = "<?php\n\$user->makeVisible('two_factor_secret');\n";
    $safeModel = "<?php\nuse Illuminate\\Database\\Eloquent\\Model;\nclass User extends Model {\n"
        ."    protected \$fillable = ['name', 'email', 'password'];\n"
        ."    protected \$hidden = ['password', 'api_secret'];\n"
        ."    protected \$casts = ['api_secret' => 'encrypted'];\n"
        ."}\n";

    expect(severities(check(Database\SensitiveColumnsExposure::class, [
        'app/Models/User.php' => $model,
        'app/Http/C.php' => $controller,
    ])))->toBe(['high', 'medium', 'medium', 'low']);

    expect(check(Database\SensitiveColumnsExposure::class, ['app/Models/User.php' => $safeModel]))->toBe([]);
});

it('reports hardcoded/plaintext passwords and interpolated DB::unprepared in migrations and seeders', function () {
    $migration = "<?php\n"
        ."DB::table('users')->insert(['email' => 'a@b.test', 'password' => Hash::make('admin123')]);\n"
        ."DB::table('users')->insert(['email' => 'b@b.test', 'password' => 'plaintext99']);\n"
        ."DB::unprepared(\"CREATE VIEW v AS SELECT * FROM \$table\");\n";
    $seeder = "<?php\nUser::create(['email' => 'c@b.test', 'password' => 'plainpass']);\n";
    $safeMigration = "<?php\nDB::unprepared('CREATE INDEX idx_a ON posts (slug)');\n";
    $safeSeeder = "<?php\nUser::create(['email' => 'c@b.test', 'password' => Hash::make(Str::random(32))]);\n";

    expect(severities(check(Database\DestructiveMigrations::class, [
        'database/migrations/2026_01_01_000000_init.php' => $migration,
        'database/seeders/AdminSeeder.php' => $seeder,
    ])))->toBe(['high', 'high', 'medium', 'low']);

    expect(check(Database\DestructiveMigrations::class, [
        'database/migrations/2026_01_01_000000_init.php' => $safeMigration,
        'database/seeders/AdminSeeder.php' => $safeSeeder,
    ]))->toBe([]);
});
