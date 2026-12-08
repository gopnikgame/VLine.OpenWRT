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
        t.after(() => { fs.rmSync(demo, { force: true }); fs.rmdirSync(dir); });
        execFileSync(process.env.PYTHON_BIN || 'python3', [path.join(__dirname, '../docs/ui-review/build-demo.py'), demo]);
        const browser = await chromium.launch({ executablePath: executable, headless: true });
        t.after(() => browser.close());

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
                            if (!url.endsWith('/subscription') || !response.ok) return response;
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
                        await tap(id('connect'));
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
