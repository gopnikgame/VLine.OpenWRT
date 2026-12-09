const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { test } = require('node:test');

// Run with a local Playwright installation and Chromium, without downloading either.
let chromium;
try {
    ({ chromium } = require(process.env.PLAYWRIGHT_CORE_PATH || 'playwright-core'));
} catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND' || process.env.PLAYWRIGHT_CORE_PATH) throw error;
}
const executable = process.env.CHROMIUM_PATH || chromium?.executablePath();
const unavailable = !chromium || !executable || !fs.existsSync(executable);
const longName = 'СевероЗападныйРезервныйМаршрутДляМобильногоПодключения · запасной';
const profile = '[Interface]\nAddress = 10.0.0.2/32\n\n[Peer]\nEndpoint = node.example.invalid:51820';

async function verifyLayout(page, activeRow) {
    const geometry = await activeRow.evaluate(row => {
        const bounds = row.getBoundingClientRect();
        const texts = [...row.querySelectorAll('bdi, span')].filter(el => !el.hidden && el.childElementCount === 0);
        return {
            rowWidth: bounds.width, rowHeight: bounds.height,
            fits: texts.every(el => {
                const box = el.getBoundingClientRect();
                const range = document.createRange();
                range.selectNodeContents(el);
                return [...range.getClientRects()].every(rect =>
                    rect.left >= bounds.left - 1 && rect.right <= bounds.right + 1 && rect.bottom <= bounds.bottom + 1) &&
                    el.scrollWidth <= box.width + 1;
            }),
            hasOverflow: document.documentElement.scrollWidth > innerWidth + 1,
        };
    });
    assert.ok(geometry.rowWidth >= 44 && geometry.rowHeight >= 44);
    assert.ok(geometry.fits, 'name, metadata and status must wrap inside the tappable row');
    assert.equal(geometry.hasOverflow, false);
    assert.ok(await page.locator('textarea[id$="-reserve-link"]').evaluate(input => getComputedStyle(input).fontSize === '16px'));
}

test('server import, tap selection and wrapping at phone and desktop widths', { skip: unavailable && 'Local Playwright and Chromium are required' },
    async t => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'luci-servers-'));
        const demo = path.join(dir, 'offline.html');
        const chromiumLog = path.join(dir, 'debug.log');
        let browser;
        t.after(async () => {
            if (browser) await browser.close();
            fs.rmSync(demo, { force: true });
            fs.rmSync(chromiumLog, { force: true });
            fs.rmdirSync(dir);
        });
        execFileSync(process.env.PYTHON_BIN || 'python3', [path.join(__dirname, '../docs/ui-review/build-demo.py'), demo]);
        // Windows' headless shell writes debug.log to the inherited working directory.
        const workingDirectory = process.cwd();
        try {
            process.chdir(dir);
            browser = await chromium.launch({ executablePath: executable, headless: true });
        } finally {
            process.chdir(workingDirectory);
        }

        await t.test('manual routing and subscription signature at 390px', async () => {
            const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
            try {
                const page = await context.newPage();
                page.setDefaultTimeout(6000);
                await page.goto(pathToFileURL(demo).href);
                const field = name => page.locator('[id$="-' + name + '"]');
                const manualOption = field('subscription-rules').locator('option[value="manual"]');
                await field('add-provider').tap();
                await field('provider-name').fill('Проверка');
                await field('subscription-url').fill('https://subscription.example.invalid/fixture');
                await field('get-servers').tap();
                await field('subscription-rules').waitFor();
                assert.equal(await manualOption.isDisabled(), true);

                await page.getByRole('tab', { name: 'Настройки' }).tap();
                await field('subscription-agent').selectOption('custom');
                await field('subscription-agent-custom').fill('Fixture/1.0 (OpenWrt)');
                await page.getByRole('button', { name: 'Сохранить User-Agent' }).tap();
                await page.getByText(/User-Agent сохранён/).waitFor();

                await page.getByText('Добавить свой профиль', { exact: true }).tap();
                await field('manual-routing-link').fill('happ://routing/onadd/eyJHbG9iYWxQcm94eSI6InRydWUifQ==');
                await page.getByRole('button', { name: 'Загрузить и сохранить' }).tap();
                await page.getByText(/Профиль сохранён. Выберите/).waitFor();
                assert.equal(await field('manual-routing-link').inputValue(), '');
                assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1), false);

                await page.getByRole('tab', { name: 'Подключение' }).tap();
                await field('subscription-rules').selectOption('manual');
                assert.equal(await manualOption.isDisabled(), false);
                await page.getByRole('button', { name: 'Сохранить выбор правил' }).tap();
                await page.waitForFunction(() => ![...document.querySelectorAll('button')].find(
                    button => button.textContent === 'Сохранить выбор правил' && !button.hidden));
            } finally {
                await context.close();
            }
        });

        await t.test('independent catalogues, pending updates and named rules at 320px', async () => {
            const context = await browser.newContext({ viewport: { width: 320, height: 820 }, isMobile: true, hasTouch: true });
            try {
                const page = await context.newPage();
                page.setDefaultTimeout(6000);
                const errors = [];
                page.on('pageerror', error => errors.push(error.message));
                page.on('dialog', dialog => dialog.accept());
                await page.route(/^https?:/, route => { errors.push('unexpected network request'); return route.abort(); });
                await page.goto(pathToFileURL(demo).href);
                await page.evaluate(() => {
                    const fetchDemo = window.fetch;
                    window.requests = [];
                    window.fetch = async (url, options) => {
                        const action = url.split('/').pop();
                        const body = Object.fromEntries(options.body);
                        delete body.token;
                        window.requests.push({ action, ...body });
                        if (window.pauseRefresh && action === 'provider_refresh') {
                            await new Promise(resolve => { window.resumeRefresh = resolve; });
                        }
                        if (window.pauseView === body.providerId && action === 'provider_view') {
                            await new Promise(resolve => { window.resumeView = resolve; });
                        }
                        if (action === 'provider_remove' && window.blockDelete) {
                            return new Response(JSON.stringify({ ok: true, blocked: true, reason: 'provider_referenced',
                                dependents: [{ id: 'provider-2', name: 'Рабочая' }] }));
                        }
                        const response = await fetchDemo(url, options);
                        if (action === 'provider_view' && window.profileState && body.providerId === 'provider-3') {
                            const data = await response.json();
                            if (window.profileState === 'broken') {
                                data.verifiedSources = [];
                                data.profileErrors = { happ: 'storage_full', incy: 'routing_invalid' };
                            } else if (window.profileState === 'retained') {
                                data.profileErrors = { happ: 'storage_full' };
                                data.verifiedAt = { happ: 1704067200 };
                            } else if (window.profileState === 'empty') {
                                data.servers = [];
                                data.lastError = 'subscription_unavailable';
                            } else if (window.profileState === 'removed') {
                                data.preferredServerId = 'removed-from-source';
                            } else if (window.profileState === 'missing') {
                                data.routingChoice = { mode: 'own', source: 'incy' };
                                data.routingSources = data.verifiedSources = ['happ'];
                                data.rulesMissing = true;
                            }
                            return new Response(JSON.stringify(data));
                        }
                        return response;
                    };
                });
                const id = end => page.locator('[id$="-' + end + '"]');
                const button = name => page.getByRole('button', { name, exact: true });
                const provider = key => page.locator('[data-provider="' + key + '"]');
                const rows = id('server-list').locator('label');
                const service = page.locator('[class$="-connection-name"]');
                const rule = id('subscription-rules');
                const format = id('routing-format');
                const visibility = async (locator, visible) => locator.waitFor({ state: visible ? 'visible' : 'hidden' });
                const textIs = (which, value) => page.waitForFunction(([suffix, text]) =>
                    document.querySelector('[id$="-' + suffix + '"]').textContent === text, [which, value]);
                const change = async (key, label) => {
                    await provider(key).tap();
                    await textIs('opened-provider', 'Подписка «' + label + '»');
                    await visibility(rows.first(), true);
                };
                const add = async (name, slug) => {
                    await id('add-provider').tap();
                    assert.equal(await id('subscription-url').getAttribute('type'), 'password');
                    await id('provider-name').fill(name);
                    await id('subscription-url').fill('https://subscription.example.invalid/' + slug);
                    await id('get-servers').tap();
                    await textIs('opened-provider', 'Подписка «' + name + '»');
                    await visibility(rows.first(), true);
                    assert.equal(await id('subscription-url').inputValue(), '');
                };
                const a = 'provider-1', b = 'provider-2', c = 'provider-3';
                await add('Домашняя', 'home');
                assert.equal(await rule.inputValue(), 'own');
                assert.equal(await id('connect').isDisabled(), true, 'two formats need explicit selection');
                await format.selectOption('happ');
                const firstServer = await rows.first().locator('input').getAttribute('value');
                await id('connect').tap();
                await textIs('connection-status', 'Подключено');
                await textIs('active-rules', 'Правила подписки «Домашняя» · Happ');
                await add('Рабочая', 'work');
                assert.match(await service.innerText(), /Домашняя/);
                assert.match(await provider(a).innerText(), /Используется/);
                assert.doesNotMatch(await provider(b).innerText(), /Используется/);
                assert.equal(await rows.first().locator('[class$="-server-active"]').isVisible(), false);
                assert.equal(await rule.inputValue(), 'none');
                await add('Ещё один сервис', 'third');
                await change(b, 'Рабочая');
                assert.deepEqual(await rule.locator('option').evaluateAll(opts => opts.map(opt => opt.value)),
                    ['own', 'none', 'provider:' + a, 'provider:' + c, 'manual']);
                assert.equal(await rule.locator('[value="own"]').isDisabled(), true);
                assert.equal(await rule.locator('[value="manual"]').isDisabled(), true);
                assert.equal(await id('support-id').inputValue(), 'DEMO-2');
                await rule.selectOption('provider:' + a);
                assert.equal(await id('connect').isDisabled(), true);
                await format.selectOption('incy');
                await button('Сохранить выбор правил').tap();
                await visibility(button('Сохранить выбор правил'), false);
                await change(c, 'Ещё один сервис');
                await page.evaluate(() => { window.pauseRefresh = true; });
                await button('Обновить серверы').tap();
                await page.waitForFunction(() => typeof window.resumeRefresh === 'function');
                await change(b, 'Рабочая');
                assert.equal(await rule.inputValue(), 'provider:' + a);
                assert.equal(await format.inputValue(), 'incy');
                await rows.nth(1).tap();
                await id('check-server').tap();
                await rows.nth(1).getByText('Недоступен', { exact: true }).waitFor();
                assert.match(await service.innerText(), /Домашняя/);
                await id('connect').tap();
                await textIs('active-rules', 'Правила подписки «Домашняя» · INCY');
                assert.match(await service.innerText(), /Рабочая/);
                const sent = await page.evaluate(() => window.requests.filter(r => r.action === 'connect').at(-1));
                assert.deepEqual([sent.providerId, sent.routingMode, sent.routingProviderId, sent.routingSource,
                    sent.activeProviderId, sent.activeServer], [b, 'provider', a, 'incy', a, firstServer]);
                const probe = await page.evaluate(() => window.requests.find(r => r.action === 'probe'));
                assert.equal(probe.providerId, b);
                assert.equal(probe.snapshot, sent.snapshot);
                await page.evaluate(() => { window.pauseRefresh = false; window.resumeRefresh(); });
                await visibility(id('disconnect'), true);
                await textIs('opened-provider', 'Подписка «Рабочая»');
                assert.equal(await rows.nth(1).locator('input').isChecked(), true);
                await change(a, 'Домашняя');
                await page.getByText('Управление подпиской', { exact: true }).tap();
                assert.equal(await id('remove-subscription').isDisabled(), true);
                assert.match(await button('Открыть «Рабочая»').innerText(), /Рабочая/);
                assert.equal(await page.evaluate(() => window.requests.some(r => r.action === 'provider_link')), false);
                await button('Показать ссылку').tap();
                await textIs('stored-link', 'https://subscription.example.invalid/home');
                await button('Переименовать').tap();
                assert.equal(await id('stored-link').textContent(), '');
                await id('provider-name').fill('Дом и семья');
                await id('get-servers').tap();
                await textIs('active-rules', 'Правила подписки «Дом и семья» · INCY');
                await change(b, 'Рабочая');
                assert.equal(await rows.nth(1).locator('input').isChecked(), true, 'restore last successful server');
                assert.equal(await rows.nth(1).locator('[class$="-server-active"]').isVisible(), true);
                await rows.nth(2).tap();
                await id('connect').tap();
                await page.getByText(/Продолжает работать «Рабочая/).waitFor();
                assert.match(await service.innerText(), /Рабочая/);
                assert.equal(await id('connection-status').innerText(), 'Подключено');
                await page.evaluate(() => { window.pauseView = 'provider-3'; });
                await provider(c).tap();
                await page.waitForFunction(() => typeof window.resumeView === 'function');
                await change(a, 'Дом и семья');
                await page.evaluate(() => { window.pauseView = null; window.resumeView(); });
                await textIs('opened-provider', 'Подписка «Дом и семья»');
                assert.equal(await id('support-id').inputValue(), 'DEMO-1');
                await page.evaluate(() => { window.profileState = 'broken'; });
                await change(c, 'Ещё один сервис');
                await page.getByText(/Недостаточно места для баз/).waitFor();
                assert.equal(await id('connect').isDisabled(), true, 'no verified profile cannot connect silently');
                await rule.selectOption('none');
                assert.equal(await id('connect').isEnabled(), true);
                await change(a, 'Дом и семья');
                await page.evaluate(() => { window.profileState = 'retained'; });
                await change(c, 'Ещё один сервис');
                await page.getByText(/Доступна последняя проверенная версия от .*2024/).waitFor();
                await change(b, 'Рабочая');
                await page.evaluate(() => { window.profileState = 'missing'; });
                await change(c, 'Ещё один сервис');
                assert.equal(await rule.inputValue(), '');
                assert.equal(await id('connect').isDisabled(), true);
                await page.getByText(/Прежние правила больше не предлагаются/).waitFor();
                await change(b, 'Рабочая');
                await page.evaluate(() => { window.profileState = 'removed'; });
                await change(c, 'Ещё один сервис');
                assert.equal(await rows.locator('input:checked').count(), 0);
                await page.getByText(/Сохранённого сервера больше нет/).waitFor();
                await change(b, 'Рабочая');
                await page.evaluate(() => { window.profileState = 'empty'; });
                await provider(c).tap();
                await page.getByText(/Поставщик не ответил на запрос обновления/).waitFor();
                await visibility(rule, true);
                await rule.selectOption('none');
                assert.equal(await button('Сохранить выбор правил').isEnabled(), true);
                assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
                await page.getByText('Управление подпиской', { exact: true }).tap();
                await button('Заменить ссылку').tap();
                assert.equal(await id('subscription-url').inputValue(), '');
                await id('subscription-url').fill('https://subscription.example.invalid/replaced');
                await id('get-servers').tap();
                await visibility(id('get-servers'), false);
                await page.getByText('Управление подпиской', { exact: true }).tap();
                await button('Показать ссылку').tap();
                await textIs('stored-link', 'https://subscription.example.invalid/replaced');
                await page.evaluate(() => { window.blockDelete = true; });
                await id('remove-subscription').tap();
                await button('Открыть «Рабочая»').waitFor();
                assert.equal(await id('remove-subscription').isDisabled(), true);
                await button('Открыть «Рабочая»').tap();
                await textIs('opened-provider', 'Подписка «Рабочая»');
                assert.equal(await id('stored-link').textContent(), '');
                await page.evaluate(() => { window.profileState = null; window.blockDelete = false; });
                await change(c, 'Ещё один сервис');
                await page.getByText('Управление подпиской', { exact: true }).tap();
                await id('remove-subscription').tap();
                await visibility(provider(c), false);
                assert.match(await service.innerText(), /Рабочая/);
                await id('add-provider').tap();
                const nameField = id('provider-name');
                const addCount = () => page.evaluate(() => window.requests.filter(req => req.action === 'provider_add').length);
                const before = await addCount();
                await id('subscription-url').fill('https://subscription.example.invalid/limits');
                for (const [value, size] of [['Я'.repeat(81), 162], ['🌍'.repeat(41), 164], ['A'.repeat(161), 161]]) {
                    await nameField.fill(value);
                    const reason = 'Название занимает ' + size + ' из 160 байт. Сократите его.';
                    assert.equal(await nameField.evaluate(el => el.validationMessage), reason);
                    await textIs('provider-name-error', reason);
                    await id('get-servers').tap();
                    assert.equal(await addCount(), before);
                    assert.equal(await nameField.evaluate(el => el.validity.customError), true);
                }
                for (const value of ['Я'.repeat(80), '🌍'.repeat(40)]) {
                    await nameField.fill(value);
                    assert.equal(await nameField.evaluate(el => el.checkValidity()), true);
                    await visibility(id('provider-name-error'), false);
                }
                await id('get-servers').tap();
                await textIs('opened-provider', 'Подписка «' + '🌍'.repeat(40) + '»');
                assert.equal(await addCount(), before + 1);
                assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), true);
                assert.deepEqual(errors, []);
            } finally {
                await context.close();
            }
        });

        for (const width of [320, 360, 390, 1280]) {
            await t.test(width + 'px', async () => {
                const mobile = width < 600;
                const context = await browser.newContext({ viewport: { width, height: 820 }, isMobile: mobile, hasTouch: mobile });
                try {
                    const page = await context.newPage();
                    const errors = [];
                    page.on('pageerror', error => errors.push(error.message));
                    await page.route(/^https?:/, route => { errors.push('unexpected network request'); return route.abort(); });
                    await page.goto(pathToFileURL(demo).href);
                    const id = end => page.locator('[id$="-' + end + '"]');
                    const tap = item => mobile ? item.tap() : item.click();
                    const reserveForm = id('reserve-name').locator('xpath=ancestor::form');
                    // A saved catalogue can contain servers from releases without display metadata.
                    await page.evaluate(() => {
                        const demoFetch = window.fetch;
                        window.fetch = async (url, options) => {
                            const response = await demoFetch(url, options);
                            if (!/\/provider_(?:add|view|refresh)$/.test(url) || !response.ok) return response;
                            const data = await response.json();
                            delete data.servers[1].details;
                            data.skipped.limit = 3;
                            return new Response(JSON.stringify(data), { headers: { 'Content-Type': 'application/json' } });
                        };
                    });
                    await tap(page.locator('#demo-fill'));
                    await tap(id('get-servers'));
                    await page.getByText('VLESS · TCP · REALITY · JSON', { exact: true }).first().waitFor();
                    assert.match(await id('server-status').textContent(), /Пропущено 5 .*неподдерживаемый формат — 1, ошибка в записи — 1, сверх лимита — 3/);
                    const rows = id('server-list').locator('label');
                    assert.equal(await rows.count(), 3);
                    assert.equal(await rows.nth(1).locator('[class$="-server-details"]').isVisible(), false);
                    assert.match(await rows.nth(2).textContent(), /HTTP · TCP · только TCP/);
                    await id('subscription-rules').selectOption('none');
                    await tap(id('connect'));
                    await page.waitForFunction(() => document.querySelector('[id$="-connection-status"]').textContent === 'Подключено');
                    assert.match(await rows.first().locator('input').getAttribute('aria-describedby'), /details-.*active-/);
                    await tap(id('reserve-title'));
                    const editor = id('reserve-link');
                    const buttons = reserveForm.getByRole('button');
                    assert.deepEqual(await buttons.allTextContents(), ['Выбрать файл', 'Сохранить сервер']);
                    assert.ok(await buttons.evaluateAll(nodes => nodes.every(node => {
                        const bounds = node.getBoundingClientRect();
                        return bounds.height >= 44 && bounds.width >= 44 && bounds.left >= 0 && bounds.right <= innerWidth;
                    })));
                    await tap(editor);
                    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
                    await page.evaluate(value => navigator.clipboard.writeText(value), profile);
                    await page.keyboard.press(process.platform === 'darwin' ? 'Meta+V' : 'Control+V');
                    await page.waitForFunction(value => document.querySelector('[id$="-reserve-link"]').value === value, profile);
                    await tap(id('save-reserve'));
                    assert.equal(await editor.inputValue(), profile, 'fixing a missing name must preserve the pasted profile');
                    assert.equal(await id('reserve-name').evaluate(input => document.activeElement === input), true);
                    await id('reserve-name').fill(longName);
                    const choosing = page.waitForEvent('filechooser');
                    await tap(reserveForm.getByRole('button', { name: 'Выбрать файл' }));
                    await (await choosing).setFiles({ name: 'example.conf', mimeType: 'text/plain', buffer: Buffer.from(profile + '\n') });
                    await page.waitForFunction(() => document.querySelector('[id$="-reserve-status"]').textContent.includes('Файл открыт'));
                    assert.equal(await editor.inputValue(), profile + '\n');
                    assert.equal(await editor.evaluate(input => document.activeElement === input), true);
                    assert.equal(await rows.count(), 3, 'choosing a file must not save it');
                    await tap(id('save-reserve'));
                    const reserveRow = rows.filter({ hasText: longName });
                    await reserveRow.waitFor();
                    assert.equal(await editor.inputValue(), '');
                    assert.equal(await reserveRow.locator('input').isChecked(), true);
                    assert.equal(await rows.first().locator('[class$="-server-active"]').isVisible(), true);
                    await tap(rows.nth(1));
                    assert.equal(await rows.nth(1).locator('input').isChecked(), true);
                    await tap(reserveRow);
                    await tap(id('connect'));
                    await page.waitForFunction(() => document.querySelector('[class$="-connection-name"]').textContent.includes('СевероЗападный'));
                    assert.match(await reserveRow.innerText(), /WireGuard · CONF/);
                    assert.match(await reserveRow.innerText(), /Активный/);
                    assert.match(await reserveRow.innerText(), /Доступен/);
                    await verifyLayout(page, reserveRow);

                    await tap(id('failover-title'));
                    await id('failover-server-0').selectOption(await rows.first().locator('input').getAttribute('value'));
                    await id('failover-server-1').selectOption(await reserveRow.locator('input').getAttribute('value'));
                    const choice = id('failover-server-1').locator('..');
                    assert.equal(await choice.locator('[class$="-server-name"]').textContent(), longName);
                    assert.equal(await choice.locator('[class$="-server-details"]').textContent(), 'WireGuard · CONF');
                    assert.equal(await choice.evaluate(el => el.scrollWidth <= el.clientWidth + 1), true);
                    await tap(page.getByRole('button', { name: 'Включить авторезерв' }));
                    await page.waitForFunction(() => document.querySelector('[id$="-failover-status"]').textContent === 'Авторезерв сохранён.');
                    if (width === 320) {
                        await tap(id('disconnect'));
                        await page.waitForFunction(() => document.querySelector('[id$="-connection-status"]').textContent === 'Отключено');
                        const largeProfile = profile + '\n#' + 'ф'.repeat(32000);
                        await page.evaluate(() => {
                            const previous = window.fetch;
                            window.fetch = (url, options) => {
                                if (url.endsWith('/save_reserve')) {
                                    window.profilePost = { link: options.body.get('link'), bodyLength: options.body.toString().length };
                                }
                                return previous(url, options);
                            };
                        });
                        await editor.fill(largeProfile);
                        await tap(id('save-reserve'));
                        await page.waitForFunction(() => document.querySelector('[id$="-reserve-status"]').textContent === 'Сервер сохранён.');
                        const sent = await page.evaluate(() => window.profilePost);
                        assert.ok(sent.bodyLength < 96 * 1024);
                        assert.match(sent.link, /^base64url:[A-Za-z0-9_-]+$/);
                        assert.equal(Buffer.from(sent.link.slice(10), 'base64url').toString('utf8'), largeProfile);
                    }
                    assert.deepEqual(errors, []);
                } finally {
                    await context.close();
                }
            });
        }
    });
