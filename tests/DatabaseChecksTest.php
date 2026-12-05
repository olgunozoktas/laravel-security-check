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
        ."Post::where(\$request->input('col'), 'x')->get();\n";
    $good = "<?php\n"
        ."\$col = match (\$request->input('sort')) { 'title' => 'title', default => 'created_at' };\n"
        ."Post::orderBy(\$col, 'desc')->get();\n"
        ."if (in_array(\$this->sortField, ['title', 'created_at'], true)) { Post::orderBy(\$this->sortField)->get(); }\n"
        ."\$colour = AccentColour::from(request()->cookie('accent'));\n";

    expect(severities(check(Database\DynamicSqlIdentifiers::class, ['app/Http/C.php' => $bad])))
        ->toBe(['high', 'high', 'high', 'high']);
    expect(check(Database\DynamicSqlIdentifiers::class, ['app/Http/C.php' => $good]))->toBe([]);
});

it('reports a Livewire sort property only when the browser can set it', function () {
    $component = static fn (string $property): string => "<?php\nnamespace App\\Livewire;\nuse Livewire\\Component;\n"
        ."class Posts extends Component\n{\n    {$property}\n\n    public function render()\n    {\n"
        ."        return view('posts', ['posts' => Post::orderBy(\$this->sortField)->get()]);\n    }\n}\n";

    expect(check(Database\DynamicSqlIdentifiers::class, ['app/Livewire/Posts.php' => $component('public string $sortField = \'id\';')]))
        ->toBe([['medium', 'app/Livewire/Posts.php', 10]]);
    // Not settable by the browser: protected, readonly or #[Locked].
    foreach (['protected string $sortField = \'id\';', 'public readonly string $sortField;', "#[Locked]\n    public string \$sortField = 'id';",
        '#[\\Livewire\\Attributes\\Locked] public string $sortField = \'id\';'] as $property) {
        expect(check(Database\DynamicSqlIdentifiers::class, ['app/Livewire/Posts.php' => $component($property)]))->toBe([], $property);
    }

    // Not a Livewire component: the value comes from the code that builds the class.
    $service = "<?php\nfinal readonly class PostQuery\n{\n    public function __construct(private string \$sortColumn) {}\n\n"
        ."    public function get(): Collection\n    {\n        return Post::query()->orderBy(\$this->sortColumn)->get();\n    }\n}\n";
    $plain = "<?php\nclass Report\n{\n    public string \$sortColumn = 'id';\n    public function rows() { return Post::orderBy(\$this->sortColumn)->get(); }\n}\n";
    expect(check(Database\DynamicSqlIdentifiers::class, ['app/Queries/PostQuery.php' => $service]))->toBe([])
        ->and(check(Database\DynamicSqlIdentifiers::class, ['app/Reports/Report.php' => $plain]))->toBe([]);

    // A trait that a component uses, and a property declared in another file: reported (the safe side).
    $trait = "<?php\ntrait WithSorting\n{\n    public string \$sortField = 'id';\n    public function sorted() { return Post::orderBy(\$this->sortField)->get(); }\n}\n";
    $child = "<?php\nclass Posts extends BaseTableComponent\n{\n    public function rows() { return Post::groupBy(\$this->groupField)->get(); }\n}\n";
    expect(severities(check(Database\DynamicSqlIdentifiers::class, ['app/Concerns/WithSorting.php' => $trait])))->toBe(['medium'])
        ->and(severities(check(Database\DynamicSqlIdentifiers::class, ['app/Tables/Posts.php' => $child])))->toBe(['medium']);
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

it('reports nested parent-child routes missing scopeBindings() or using withoutScopedBindings()', function () {
    Illuminate\Support\Facades\Route::get('teams/{team}/invoices/{invoice}', fn () => 1);
    Illuminate\Support\Facades\Route::get('orgs/{org}/projects/{project}', fn () => 1)->withoutScopedBindings();
    Illuminate\Support\Facades\Route::get('teams/{team}/posts/{post}', fn () => 1)->scopeBindings();
    Illuminate\Support\Facades\Route::get('teams/{team}/posts/{post:slug}', fn () => 1);
    // Routes where the second parameter is a scalar (not an Eloquent Model) are skipped.
    Illuminate\Support\Facades\Route::get('workspaces/{workspace}/docs/{nodeType}', fn (Illuminate\Database\Eloquent\Model $workspace, string $nodeType) => 1)->withoutScopedBindings();

    expect(severities(check(Database\ScopedRouteBindings::class)))->toBe(['low', 'medium']);
});

it('reports non-atomic balance/stock mutations outside DB::transaction() / lockForUpdate()', function () {
    $bad = "<?php\n\$wallet->balance -= \$amount;\n\$wallet->save();\n";
    $good = "<?php\nDB::transaction(function () use (\$id, \$amount) {\n    \$wallet = Wallet::whereKey(\$id)->lockForUpdate()->first();\n    \$wallet->balance -= \$amount;\n    \$wallet->save();\n});\n";
    expect(severities(check(Database\AtomicBalanceMutation::class, ['app/Services/Pay.php' => $bad])))->toBe(['medium']);
    expect(check(Database\AtomicBalanceMutation::class, ['app/Services/Pay.php' => $good]))->toBe([]);
});

it('reports CLI database commands passing passwords in arguments', function () {
    $pgEnv = 'PGPASS'.'WORD';
    $bad = "<?php\nexec(\"mysqldump -u root -p\$pass db > out.sql\");\nshell_exec(\"{$pgEnv}=\$pw pg_dump mydb\");\n";
    $good = "<?php\nProcess::env(['MYSQL_PWD' => \$pass])->run(['mysqldump', '-u', 'backup', 'db']);\n";
    expect(severities(check(Database\CliDbPasswordExposure::class, ['app/Console/Backup.php' => $bad])))->toBe(['high', 'high']);
    expect(check(Database\CliDbPasswordExposure::class, ['app/Console/Backup.php' => $good]))->toBe([]);
});

it('checks Eloquent strict mode and enforceMorphMap only when --strict is active', function () {
    makeApp(['app/Providers/AppServiceProvider.php' => "<?php\nclass AppServiceProvider { public function boot(): void {} }\n"]);
    $check = app(Database\EloquentStrictMode::class);
    expect($check->applies(new Olgun\SecurityCheck\Context(app(), strict: false)))->toBeFalse();
    expect(array_map(static fn ($f): string => $f->severity->value, $check->run(new Olgun\SecurityCheck\Context(app(), strict: true))))
        ->toBe(['low', 'low']);

    makeApp(['app/Providers/AppServiceProvider.php' => "<?php\nModel::shouldBeStrict();\nRelation::enforceMorphMap(['user' => User::class]);\n"]);
    expect($check->run(new Olgun\SecurityCheck\Context(app(), strict: true)))->toBe([]);
});

it('reports unscoped DB::table() queries inside multi-tenant apps', function () {
    $composer = json_encode(['require' => ['stancl/tenancy' => '^3.0']]);
    $bad = "<?php\n\$rows = DB::table('invoices')->where('status', 'open')->get();\n";
    $good = "<?php\n\$rows = DB::table('invoices')->where('tenant_id', tenant('id'))->get();\n";
    expect(severities(check(Database\MultiTenancyBypass::class, ['composer.json' => $composer, 'app/Http/Controllers/InvoiceController.php' => $bad])))->toBe(['medium']);
    expect(check(Database\MultiTenancyBypass::class, ['composer.json' => $composer, 'app/Http/Controllers/InvoiceController.php' => $good]))->toBe([]);
});

it('reports public backup disks and unencrypted production DB backups', function () {
    app()['env'] = 'production';
    config()->set('backup', ['backup' => ['destination' => ['disks' => ['public']], 'password' => null]]);
    expect(severities(check(Database\BackupStorageSecurity::class)))->toBe(['high', 'medium']);

    config()->set('backup', ['backup' => ['destination' => ['disks' => ['s3-private']], 'password' => 'strong-pass']]);
    config()->set('filesystems.disks.s3-private', ['driver' => 's3', 'visibility' => 'private']);
    expect(check(Database\BackupStorageSecurity::class))->toBe([]);
});
