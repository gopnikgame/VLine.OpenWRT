const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const resources = path.join(__dirname, '../luci/htdocs/luci-static/resources');
const namespace = 'vpn-routing';

function loadModules(fetch) {
    // LuCI gives factories instances for custom modules and constructors for its built-in classes.
    class Base {
        static extend(methods) {
            class Module extends this {}
            Object.assign(Module.prototype, methods);
            return Module;
        }
    }
    const loaded = new Map([['baseclass', Base], ['view', Base]]);
    const luci = { url: (...parts) => '/' + parts.join('/'), env: { token: 'test-session' } };

    function load(name, ancestors = []) {
        if (loaded.has(name)) return loaded.get(name);
        assert.ok(!ancestors.includes(name), 'Cyclic LuCI dependency: ' + [...ancestors, name].join(' -> '));
        const source = fs.readFileSync(path.join(resources, ...name.split('.')) + '.js', 'utf8');
        assert.doesNotMatch(source, /\bObject\.hasOwn\s*\(/, name + ' must support browsers without Object.hasOwn');
        // Only leading directives are resolved by the OpenWrt 24.10 class loader.
        const prologue = source.split(/\r?\n\r?\n/, 1)[0];
        const aliases = [];
        const dependencies = [];
        for (const line of prologue.split(/\r?\n/)) {
            if (line === "'use strict';") continue;
            const declaration = /^'require ([\w.-]+)(?: as ([A-Za-z_]\w*))?';$/.exec(line);
            assert.ok(declaration, 'Unexpected LuCI directive in ' + name);
            const [, dependency, alias] = declaration;
            aliases.push(alias || dependency.replace(/[^\w]/g, '_'));
            dependencies.push(load(dependency, [...ancestors, name]));
        }
        const Module = new Function('L', 'fetch', ...aliases, source)(luci, fetch, ...dependencies);
        assert.ok(Module.prototype instanceof Base, name + ' must return a LuCI class');
        const instance = new Module();
        loaded.set(name, instance);
        return instance;
    }

    return load;
}

test('LuCI loads the menu view and its transitive classes using their declared resource paths', () => {
    const menuDirectory = path.join(__dirname, '../luci/root/usr/share/luci/menu.d');
    const menu = JSON.parse(fs.readFileSync(path.join(menuDirectory, 'luci-app-' + namespace + '.json'), 'utf8'));
    const entry = menu['admin/network/' + namespace].action.path;
    const load = loadModules();
    const page = load('view.' + entry.replaceAll('/', '.'));
    assert.equal(typeof page.render, 'function');
    assert.deepEqual([page.handleSave, page.handleSaveApply, page.handleReset], [null, null, null]);

    const plan = { revision: 'plan-1', enabled: true, autoReturn: false, state: 'standby', servers: [
        { id: 'one', name: 'Main', available: true }, { id: 'two', name: 'Backup', available: false },
    ] };
    const failover = load(namespace + '.failover');
    assert.deepEqual(failover.read(plan), plan);
    assert.throws(() => failover.read({ ...plan, servers: [plan.servers[0], plan.servers[0]] }));
    const dns = load(namespace + '.dns');
    assert.throws(() => dns.read({ profile: 'custom', addresses: [], encryptedAvailable: true, bootstrap: '300.0.0.1' }));
    const routing = load(namespace + '.routing');
    assert.deepEqual(routing.readStatus({}, { state: 'applied' }), { state: 'unverified' });
});

test('server labels keep public connection fields in order and support saved entries without metadata', () => {
    const { serverDetails } = loadModules()(namespace + '.common');
    assert.equal(serverDetails({ format: 'JSON', security: 'REALITY', protocol: 'VLESS', transport: 'TCP' }),
        'VLESS · TCP · REALITY · JSON');
    assert.equal(serverDetails({ protocol: 'HTTP', tcpOnly: true }), 'HTTP · только TCP');
    assert.equal(serverDetails({ protocol: 'WireGuard', format: 'CONF' }), 'WireGuard · CONF');
    assert.equal(serverDetails(undefined), '');
    assert.equal(serverDetails({ protocol: '<img>', transport: 'tcp://example.invalid', format: 42, link: 'secret' }), '');
});

test('LuCI connection and settings share a same-origin POST with the current session token', async () => {
    const calls = [];
    const load = loadModules((url, options) => { calls.push([url, options]); });
    const signal = new AbortController().signal;
    await load(namespace + '.common').post('probe', { server: 'fixture', token: 'stale' }, signal);
    assert.equal(calls.length, 1);
    const [url, options] = calls[0];
    assert.equal(url, '/admin/network/' + namespace + '/probe');
    assert.deepEqual(Object.fromEntries(options.body), { server: 'fixture', token: 'test-session' });
    assert.equal(options.signal, signal);
    assert.equal(options.method, 'POST');
    assert.equal(options.mode, 'same-origin');
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
});
