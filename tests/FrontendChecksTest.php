<?php

declare(strict_types=1);

use Olgun\SecurityCheck\Checks\Frontend;

it('reports React dangerouslySetInnerHTML without sanitizer, javascript: hrefs and tainted hrefs', function () {
    $bad = implode("\n", [
        'export function Card({ html, next }: any) {',
        '  return (',
        '    <div>',
        '      <div dangerouslySetInnerHTML={{ __html: html }} />',
        '      <div dangerouslySetInnerHTML={{ __html: location.search }} />',
        '      <script dangerouslySetInnerHTML={{ __html: JSON.stringify(next) }} />',
        '      <a href="javascript:alert(1)">click</a>',
        '      <a href={searchParams.get("next")}>go</a>',
        '    </div>',
        '  );',
        '}',
    ]);
    $good = implode("\n", [
        'export function Safe({ html, data }: any) {',
        '  // <div dangerouslySetInnerHTML={{ __html: html }} />',
        '  return (',
        '    <div>',
        '      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />',
        '      <script dangerouslySetInnerHTML={{ __html: JSON.stringify(data).replace(/</g, "\\u003c") }} />',
        '      <a href="/dashboard">ok</a>',
        '    </div>',
        '  );',
        '}',
    ]);
    expect(severities(check(Frontend\ReactDangerousHtml::class, ['resources/js/Card.tsx' => $bad])))
        ->toBe(['medium', 'high', 'low', 'high', 'medium']);
    expect(check(Frontend\ReactDangerousHtml::class, ['resources/js/Safe.tsx' => $good]))->toBe([]);
});

it('reports Vue v-html, Svelte {@html} and unsafe Vue URL bindings while accepting DOMPurify', function () {
    $vue = "<template>\n<div v-html=\"bio\"></div>\n<div v-html=\"DOMPurify.sanitize(bio)\"></div>\n<a :href=\"\$route.query.next\">go</a>\n<!-- <div v-html=\"commented\"></div> -->\n</template>\n";
    $svelte = "<div class=\"x\">{@html rawContent}</div>\n<div>{@html DOMPurify.sanitize(rawContent)}</div>\n";
    expect(severities(check(Frontend\VueDangerousHtml::class, [
        'resources/js/Profile.vue' => $vue,
        'resources/js/Note.svelte' => $svelte,
    ])))->toBe(['medium', 'medium', 'medium']);
});

it('reports browser DOM XSS sinks in JS/TS and Blade inline scripts, skipping literals and sanitizers', function () {
    $js = implode("\n", [
        'el.innerHTML = userInput;',
        'el.outerHTML = location.hash;',
        'el.insertAdjacentHTML("beforeend", item.html);',
        'document.write(snippet);',
        'el.innerHTML = "";',
        'el.innerHTML = "<span>static</span>";',
        'el.innerHTML = DOMPurify.sanitize(userInput);',
        '// el.innerHTML = commented;',
    ]);
    $blade = "<script>\nbox.innerHTML = payload;\n</script>\n";
    expect(severities(check(Frontend\DomXssSinks::class, [
        'resources/js/dom.ts' => $js,
        'resources/views/p.blade.php' => $blade,
    ])))->toBe(['medium', 'high', 'medium', 'medium', 'medium']);
});

it('reports dynamic JS code execution (eval, new Function, string setTimeout, tainted import)', function () {
    $bad = implode("\n", [
        'eval(code);',
        'const fn = new Function("x", body);',
        'setTimeout("alert(1)", 100);',
        'setTimeout(`run(${x})`, 100);',
        'import(searchParams.get("mod"));',
    ]);
    $good = implode("\n", [
        '// eval(commented);',
        'setTimeout(() => run(), 100);',
        'const data = JSON.parse(raw);',
    ]);
    expect(severities(check(Frontend\JsDynamicCodeExecution::class, ['resources/js/a.js' => $bad])))
        ->toBe(['high', 'high', 'medium', 'high', 'high']);
    expect(check(Frontend\JsDynamicCodeExecution::class, ['resources/js/a.js' => $good]))->toBe([]);
});

it('reports secrets written to localStorage, sessionStorage or document.cookie', function () {
    $bad = implode("\n", [
        "localStorage.setItem('access_token', res.token);",
        'sessionStorage.jwt = token;',
        'document.cookie = `auth_token=${tok}`;',
    ]);
    $good = "localStorage.setItem('theme', 'dark');\n";
    expect(severities(check(Frontend\ClientStorageSecrets::class, ['resources/js/auth.ts' => $bad])))
        ->toBe(['medium', 'medium', 'medium']);
    expect(check(Frontend\ClientStorageSecrets::class, ['resources/js/auth.ts' => $good]))->toBe([]);
});

it('reports secret-named VITE_/MIX_/NEXT_PUBLIC_/REACT_APP_ env vars and skips publishable keys', function () {
    $files = [
        '.env.example' => "VITE_STRIPE_SECRET=\nVITE_STRIPE_PUBLISHABLE_KEY=\nVITE_PUSHER_APP_KEY=\nVITE_APP_KEY=\n",
        'resources/js/api.ts' => "const k = import.meta.env.VITE_API_SECRET;\nconst ok = import.meta.env.VITE_PUBLIC_URL;\n",
    ];
    expect(severities(check(Frontend\FrontendEnvLeak::class, $files)))->toBe(['high', 'high', 'high']);
});

it('reports Inertia shared raw User models and secret config props, skipping ->only() projections', function () {
    $bad = "<?php\nuse Inertia\\Middleware;\nclass HandleInertiaRequests extends Middleware {\n"
        ."    public function share(\$request): array {\n"
        ."        return [\n"
        ."            'user' => \$request->user(),\n"
        ."            'key' => config('services.stripe.secret'),\n"
        ."        ];\n"
        ."    }\n}\n";
    $good = "<?php\nuse Inertia\\Middleware;\nclass HandleInertiaRequests extends Middleware {\n"
        ."    public function share(\$request): array {\n"
        ."        return [\n"
        ."            'user' => \$request->user()?->only('id', 'name'),\n"
        ."            'appName' => config('app.name'),\n"
        ."        ];\n"
        ."    }\n}\n";
    expect(severities(check(Frontend\InertiaSharedPropsLeak::class, ['app/Http/Middleware/HandleInertiaRequests.php' => $bad])))
        ->toBe(['medium', 'high']);
    expect(check(Frontend\InertiaSharedPropsLeak::class, ['app/Http/Middleware/HandleInertiaRequests.php' => $good]))->toBe([]);
});

it('reports message listeners missing event.origin checks and wildcard postMessage()', function () {
    $bad = implode("\n", [
        "window.addEventListener('message', (e) => {",
        '  applyState(e.data);',
        '});',
        "parent.postMessage({ token: authToken }, '*');",
        "parent.postMessage({ ping: true }, '*');",
    ]);
    $good = implode("\n", [
        "window.addEventListener('message', (e) => {",
        '  if (e.origin !== window.location.origin) return;',
        '  applyState(e.data);',
        '});',
        'parent.postMessage({ token: authToken }, window.location.origin);',
    ]);
    expect(severities(check(Frontend\PostMessageOrigin::class, ['resources/js/msg.ts' => $bad])))
        ->toBe(['medium', 'medium', 'low']);
    expect(check(Frontend\PostMessageOrigin::class, ['resources/js/msg.ts' => $good]))->toBe([]);
});

it('reports JS open redirects, Math.random() secrets and jwt.decode() without verify', function () {
    expect(severities(check(Frontend\JsOpenRedirect::class, [
        'resources/js/nav.ts' => "window.location.href = searchParams.get('next');\n",
    ])))->toBe(['medium']);
    expect(check(Frontend\JsOpenRedirect::class, [
        'resources/js/nav.ts' => "window.location.href = '/home';\n",
    ]))->toBe([]);

    expect(severities(check(Frontend\JsWeakRandom::class, [
        'resources/js/rng.ts' => "const csrfToken = Math.random().toString(36);\nconst dice = Math.random();\n",
    ])))->toBe(['medium']);

    expect(severities(check(Frontend\JwtDecodeWithoutVerify::class, [
        'resources/js/jwt.ts' => "const claims = jwtDecode(tok);\nif (claims.isAdmin) allow();\n",
    ])))->toBe(['medium']);
    expect(severities(check(Frontend\JwtDecodeWithoutVerify::class, [
        'resources/js/jwt.ts' => "const claims = jwtDecode(tok);\nconsole.log(claims.exp);\n",
    ])))->toBe(['low']);
});

it('reports insecure iframes and unsafe target="_blank" links', function () {
    $tsx = implode("\n", [
        '<iframe src={url} sandbox="allow-scripts allow-same-origin" />',
        '<iframe src={url} />',
        '<iframe src={url} sandbox="allow-scripts" />',
        '<a href={ext} target="_blank" rel="opener">bad</a>',
        '<a href="https://example.com" target="_blank">missing</a>',
        '<a href="https://example.com" target="_blank" rel="noopener noreferrer">good</a>',
    ]);
    expect(severities(check(Frontend\InsecureIframe::class, ['resources/js/Embed.tsx' => $tsx])))->toBe(['medium', 'low']);
    expect(severities(check(Frontend\UnsafeTargetBlank::class, ['resources/js/Embed.tsx' => $tsx])))->toBe(['medium', 'low']);
});
