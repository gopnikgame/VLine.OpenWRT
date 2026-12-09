'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, setStatus, field, copyField, post, validServerId, validServerName } = common;

function subscriptionUrl(value) {
	if (typeof value !== 'string' || value.length > 8192 || !/^https:\/\//i.test(value) || /[\s\\]/.test(value))
		return null;
	try {
		const url = new URL(value);
		return url.protocol === 'https:' && !url.username && !url.password && !url.hash ? value : null;
	} catch {
		return null;
	}
}

function trafficSize(bytes) {
	const units = ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ', 'ПиБ'];
	let unit = 0;
	while (bytes >= 1024 && unit < units.length - 1) {
		bytes /= 1024;
		unit++;
	}
	return bytes.toLocaleString('ru-RU', { maximumFractionDigits: unit ? 1 : 0 }) + '\u00a0' + units[unit];
}

function subscriptionCard() {
	const provider = text('bdi', 'vpn-routing-provider-name', '');
	const usage = text('span', 'vpn-routing-traffic-value', '');
	const meter = E('progress', { class: 'vpn-routing-traffic-meter', max: '1', 'aria-label': 'Доля использованного трафика' });
	const traffic = E('div', { class: 'vpn-routing-traffic', hidden: '' }, [
		E('div', { class: 'vpn-routing-traffic-summary' }, [text('span', 'vpn-routing-hint', 'Расход трафика'), usage]), meter,
	]);
	const id = PREFIX + 'support-id';
	const supportId = E('input', { id, class: 'vpn-routing-field', readonly: '', type: 'text', spellcheck: 'false' });
	const copy = text('button', 'vpn-routing-button', 'Копировать', { type: 'button', 'aria-label': 'Копировать ID поддержки' });
	const feedback = text('p', 'vpn-routing-hint vpn-routing-copy-feedback', '', { role: 'status' });
	const support = E('div', { class: 'vpn-routing-support', hidden: '' }, [
		text('label', 'vpn-routing-hint', 'ID для поддержки', { for: id }),
		E('div', { class: 'vpn-routing-support-actions' }, [supportId, copy]), feedback,
	]);
	const heading = E('div', { class: 'vpn-routing-provider' }, [text('span', 'vpn-routing-hint', 'Провайдер VPN'), provider]);
	const node = E('div', { class: 'vpn-routing-subscription-card', hidden: '' }, [heading, traffic, support]);
	copy.addEventListener('click', () => copyField(supportId, copy, feedback, 'ID'));

	return {
		node,
		update(data) {
			const metadata = data?.metadata;
			const host = typeof data?.host === 'string' && data.host.length <= 253 && /^[a-z0-9.-]+$/i.test(data.host) ? data.host : '';
			const name = validServerName(metadata?.provider, 256) ? metadata.provider : host;
			const used = Number.isSafeInteger(metadata?.usedBytes) && metadata.usedBytes >= 0 ? metadata.usedBytes : null;
			const limit = Number.isSafeInteger(metadata?.limitBytes) && metadata.limitBytes >= 0 ? metadata.limitBytes : null;
			const supportValue = typeof metadata?.supportId === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(metadata.supportId)
				? metadata.supportId : '';
			heading.hidden = !name;
			provider.textContent = name;
			traffic.hidden = used === null;
			meter.hidden = used === null || limit === null || limit === 0;
			if (used !== null) {
				usage.textContent = trafficSize(used) + (limit === 0 ? ' · без лимита' : limit ? ' из ' + trafficSize(limit) : '');
				if (!meter.hidden) {
					meter.value = Math.min(used / limit, 1);
					meter.setAttribute('aria-valuetext', usage.textContent);
				}
			}
			if (supportId.value !== supportValue) {
				supportId.value = supportValue;
				feedback.textContent = '';
			}
			support.hidden = !supportValue;
			node.hidden = !name && used === null && !supportValue;
		},
	};
}

function skippedSummary(skipped) {
	if (!skipped || typeof skipped !== 'object')
		return '';
	const reasons = [];
	let total = 0;
	for (const [key, label] of [['unsupported', 'неподдерживаемый формат'], ['invalid', 'ошибка в записи'], ['limit', 'сверх лимита']]) {
		const count = skipped[key];
		if (Number.isSafeInteger(count) && count > 0) {
			total += count;
			reasons.push(label + ' — ' + count);
		}
	}
	return reasons.length ? 'Пропущено ' + total + ' (' + reasons.join(', ') + ').' : '';
}

function updatedLabel(stamp) {
	if (!stamp) return 'Время обновления неизвестно';
	const date = new Date(typeof stamp === 'number' && stamp < 1e12 ? stamp * 1000 : stamp);
	return Number.isFinite(date.getTime()) ? 'Обновлено ' + date.toLocaleString('ru-RU', { day: 'numeric',
		month: 'short', hour: '2-digit', minute: '2-digit' }) : 'Время обновления неизвестно';
}

function subscriptionPanel(showCatalog, listChanged) {
	const button = (label, action, attrs = {}) => {
		const el = text('button', 'vpn-routing-button', label, { type: 'button', ...attrs });
		el.addEventListener('click', action);
		return el;
	};
	const heading = text('h2', '', 'Мои подписки', { id: PREFIX + 'subscription-title' });
	const list = E('div', { class: 'vpn-routing-providers', 'aria-labelledby': heading.id });
	const status = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'server-status', role: 'status', 'aria-atomic': 'true' });
	const notice = text('p', 'vpn-routing-hint', '', { role: 'status', 'aria-atomic': 'true' });
	const add = button('Добавить подписку', () => edit('add'), { id: PREFIX + 'add-provider' });
	const name = field('provider-name', 'Название подписки', { placeholder: 'Например, Домашняя' });
	const url = field('subscription-url', 'HTTPS-ссылка на подписку', { type: 'password', placeholder: 'https://…' });
	const nameByteLimit = 160;
	const nameError = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'provider-name-error', hidden: '', 'aria-live': 'polite' });
	name.node.appendChild(nameError);
	name.input.setAttribute('aria-describedby', nameError.id);
	url.input.maxLength = 8192;
	url.input.inputMode = 'url';
	const submit = text('button', 'vpn-routing-button vpn-routing-primary', 'Добавить', { type: 'submit', id: PREFIX + 'get-servers' });
	const cancel = button('Отмена', () => { closeForm(); add.focus(); });
	const revealInput = button('Показать ввод', () => {
		const visible = url.input.type === 'password';
		url.input.type = visible ? 'text' : 'password';
		revealInput.textContent = visible ? 'Скрыть ввод' : 'Показать ввод';
		revealInput.setAttribute('aria-pressed', String(visible));
	}, { 'aria-controls': url.input.id, 'aria-pressed': 'false' });
	const form = E('form', { class: 'vpn-routing-connection-form', novalidate: '', hidden: '' }, [
		name.node, url.node, E('div', { class: 'vpn-routing-actions' }, [submit, revealInput, cancel]),
	]);
	const card = subscriptionCard();
	const currentTitle = text('h3', 'vpn-routing-provider-name', '', { id: PREFIX + 'opened-provider' });
	const refresh = button('Обновить серверы', () => mutate('provider_refresh', { providerId: viewed }));
	const storedLink = text('code', 'vpn-routing-subscription-link', '', { id: PREFIX + 'stored-link', hidden: '' });
	const show = button('Показать ссылку', revealLink, { 'aria-controls': storedLink.id, 'aria-expanded': 'false' });
	const rename = button('Переименовать', () => edit('rename'));
	const replace = button('Заменить ссылку', () => edit('replace'));
	const remove = button('Удалить подписку', () => {
		const row = registry.find(item => item.id === viewed);
		if (row && !remove.disabled && window.confirm('Удалить подписку «' + row.name + '» с роутера?'))
			mutate('provider_remove', { providerId: viewed });
	}, { id: PREFIX + 'remove-subscription' });
	const dependency = text('p', 'vpn-routing-hint', '', { hidden: '' });
	const dependencies = E('div', { class: 'vpn-routing-actions' });
	const manage = E('details', { class: 'vpn-routing-advanced' }, [
		text('summary', '', 'Управление подпиской'),
		E('div', { class: 'vpn-routing-advanced-body' }, [
			E('div', { class: 'vpn-routing-actions' }, [show, rename, replace, remove]), storedLink, dependency, dependencies,
		]),
	]);
	const panel = E('div', { class: 'vpn-routing-form-field', hidden: '' }, [
		currentTitle, card.node, E('div', { class: 'vpn-routing-actions' }, [refresh]), manage, status,
	]);
	const node = E('section', { class: 'vpn-routing-connection-form', 'aria-labelledby': heading.id }, [
		heading, list, E('div', { class: 'vpn-routing-actions' }, [add]), form, notice, panel,
	]);

	let registry = [];
	let viewed = '';
	let view = null;
	let viewVersion = 0;
	let listVersion = 0;
	let secretVersion = 0;
	let editVersion = 0;
	let editing = '';
	let editTarget = '';
	let active = null;
	let globalBusy = false;
	let dependenciesFromServer = null;
	let blockedInUse = false;
	const pending = new Set();
	const messages = {
		provider_missing: 'Подписка удалена. Обновите список.', provider_duplicate: 'Эта подписка уже добавлена.',
		provider_referenced: 'Другие подписки используют эти правила.', provider_in_use: 'Подписка сейчас используется.',
		storage_full: 'Для сохранения правил не хватает свободной памяти во флеше роутера.',
		provider_limit: 'Достигнут предел сохранённых подписок.', provider_name_invalid: 'Проверьте название подписки.',
		subscription_unavailable: 'Поставщик не ответил на запрос обновления.',
		unsupported_subscription: 'В подписке нет поддерживаемых серверов.',
		hwid_limit_reached: 'Поставщик подписки сообщил о лимите устройств.', hwid_rejected: 'Поставщик отклонил HWID роутера.',
		operation_pending: 'Роутер завершает другую операцию. Повторите действие.',
		stale_snapshot: 'Данные изменились. Откройте подписку заново.',
		routing_missing: 'У источника нет проверенных правил этого формата.',
	};
	function validProvider(row) {
		return row && validServerId(row.id) && validServerName(row.name) && Number.isInteger(row.serverCount) && row.serverCount >= 0;
	}
	function message(err) {
		return messages[err.code] || (err.name === 'AbortError' ? 'LuCI не ответил вовремя.' : 'Не удалось выполнить действие. Попробуйте ещё раз.');
	}
	async function call(action, values = {}) {
		const controller = new AbortController();
		const timer = window.setTimeout(() => controller.abort(), 60000);
		try {
			const reply = await post(action, values, controller.signal);
			const result = await reply.json();
			if (!reply.ok || result?.ok !== true || result.blocked) {
				const error = new Error('provider request');
				error.code = result?.error || result?.reason;
				error.dependencies = result?.dependents;
				throw error;
			}
			return result;
		} finally { window.clearTimeout(timer); }
	}
	function hideLink() {
		secretVersion++;
		storedLink.textContent = '';
		storedLink.hidden = true;
		show.textContent = 'Показать ссылку';
		show.setAttribute('aria-expanded', 'false');
	}
	async function revealLink() {
		if (!storedLink.hidden) { hideLink(); return; }
		const id = viewed, token = ++secretVersion;
		try {
			const result = await call('provider_link', { providerId: id });
			if (token !== secretVersion || viewed !== id || !manage.open) return;
			if (!subscriptionUrl(result.url)) throw new Error('invalid link');
			storedLink.textContent = result.url;
			storedLink.hidden = false;
			show.textContent = 'Скрыть ссылку';
			show.setAttribute('aria-expanded', 'true');
		} catch (err) {
			if (token === secretVersion) setStatus(notice, 'error', message(err));
		}
	}
	function closeForm() {
		editVersion++;
		editing = editTarget = '';
		form.hidden = true;
		name.input.value = url.input.value = '';
		url.input.type = 'password';
		revealInput.textContent = 'Показать ввод';
		revealInput.setAttribute('aria-pressed', 'false');
		name.input.removeAttribute('aria-invalid');
		name.input.setCustomValidity('');
		nameError.hidden = true;
		nameError.textContent = '';
		url.input.removeAttribute('aria-invalid');
	}
	function edit(mode) {
		closeForm();
		hideLink();
		manage.open = false;
		editing = mode;
		editTarget = mode === 'add' ? '' : viewed;
		name.node.hidden = mode === 'replace';
		url.node.hidden = revealInput.hidden = mode === 'rename';
		name.input.placeholder = mode === 'add' ? 'Необязательно, по умолчанию — имя поставщика' : 'Название подписки';
		submit.textContent = mode === 'add' ? 'Добавить' : mode === 'rename' ? 'Сохранить название' : 'Заменить ссылку';
		if (mode === 'rename') name.input.value = registry.find(row => row.id === viewed)?.name || '';
		form.hidden = false;
		setStatus(notice, 'idle', '');
		(mode === 'rename' ? name.input : url.input).focus();
	}
	function controls() {
		const row = registry.find(item => item.id === viewed);
		const busy = pending.has(viewed);
		const connected = active && active.state !== 'disconnected';
		const used = blockedInUse || (connected && (active.activeProviderId === viewed || active.routingProviderId === viewed));
		const refs = dependenciesFromServer || registry.filter(item => item.id !== viewed &&
			item.routingChoice?.mode === 'provider' && item.routingChoice.providerId === viewed);
		const names = refs.filter(item => validServerId(item.id) && validServerName(item.name));
		refresh.disabled = !row || busy;
		rename.disabled = replace.disabled = show.disabled = !row || busy || globalBusy;
		remove.disabled = !row || busy || globalBusy || !active || used || names.length > 0;
		add.disabled = pending.has('add') || globalBusy;
		submit.disabled = pending.has(editTarget || 'add') || globalBusy;
		dependency.textContent = [used ? 'Чтобы удалить эту подписку, сначала переключите или отключите действующее подключение.' : '',
			names.length ? 'Переназначьте правила в подписках: ' + names.map(item => '«' + item.name + '»').join(', ') + '.' : ''].filter(Boolean).join(' ');
		dependency.hidden = !dependency.textContent;
		const key = names.map(item => item.id + '/' + item.name).join('|');
		if (dependencies.dataset.items !== key) {
			dependencies.dataset.items = key;
			dependencies.replaceChildren(...names.map(item => button('Открыть «' + item.name + '»', () => open(item.id))));
		}
	}
	function drawList() {
		const focus = document.activeElement?.dataset?.provider;
		const buttons = registry.map(row => {
			const current = active && active.state !== 'disconnected' && active.activeSource !== 'reserve' && active.activeProviderId === row.id;
			const item = E('button', { type: 'button', class: 'vpn-routing-provider-row',
				'data-provider': row.id, 'aria-pressed': String(viewed === row.id) }, [
				text('bdi', 'vpn-routing-provider-name', row.name),
				text('span', 'vpn-routing-server-details', 'Серверов: ' + row.serverCount + ' · ' + updatedLabel(row.updatedAt)),
				...(current ? [text('span', 'vpn-routing-server-active', 'Используется')] : []),
			]);
			item.addEventListener('click', () => open(row.id));
			return item;
		});
		list.replaceChildren(...buttons);
		if (focus) buttons.find(item => item.dataset.provider === focus)?.focus();
		const row = registry.find(item => item.id === viewed);
		currentTitle.textContent = row ? 'Подписка «' + row.name + '»' : '';
		panel.hidden = !row;
		card.update(row ? { ...row, ...(view || {}) } : null);
		controls();
	}
	function acceptView(data, force) {
		if (data.providerId !== viewed || !Array.isArray(data.servers)) throw new Error('wrong catalogue');
		showCatalog(data, force);
		view = data;
		const summary = data.savedOnly ? 'Сохранённый сервер подписки.' : 'Серверов в подписке: ' + data.servers.length + '.';
		const missing = data.preferredServerId && !data.savedOnly && !data.servers.some(item => item.id === data.preferredServerId)
			? 'Сохранённого сервера больше нет в каталоге. Выберите другой сервер.' : '';
		const failure = data.lastError && (messages[data.lastError] || 'Не удалось обновить список у поставщика.');
		setStatus(status, failure ? 'error' : 'idle', [failure, missing, summary, skippedSummary(data.skipped)].filter(Boolean).join(' '));
		drawList();
	}
	async function open(id, force = false) {
		if (!registry.some(row => row.id === id)) return;
		if (id === viewed && view && !force) return;
		const token = ++viewVersion;
		if (id !== viewed) {
			viewed = id;
			view = null;
			dependenciesFromServer = null;
			blockedInUse = false;
			closeForm();
			hideLink();
			manage.open = false;
			showCatalog(null);
			setStatus(notice, 'idle', '');
		}
		drawList();
		setStatus(status, 'busy', 'Открываем серверы…');
		try {
			const result = await call('provider_view', { providerId: id });
			if (viewed === id && token === viewVersion) acceptView(result, false);
		} catch (err) {
			if (viewed === id && token === viewVersion) setStatus(status, 'error', message(err));
		}
	}
	async function loadList(prefer) {
		const token = ++listVersion, opened = viewVersion;
		try {
			const result = await call('providers');
			if (token !== listVersion) return;
			if (!Array.isArray(result.providers) || !result.providers.every(validProvider) ||
			    new Set(result.providers.map(row => row.id)).size !== result.providers.length ||
			    (result.hasManualRouting !== undefined && typeof result.hasManualRouting !== 'boolean')) throw new Error('invalid list');
			const previous = registry.find(row => row.id === viewed);
			registry = result.providers;
			drawList();
			listChanged(result.hasManualRouting);
			const wanted = (opened === viewVersion && registry.find(row => row.id === prefer)) || registry.find(row => row.id === viewed)
				|| registry.find(row => row.id === (active?.activeProviderId || active?.savedProviderId || result.activeProviderId)) || registry[0];
			if (wanted && (wanted.id !== viewed || !view)) await open(wanted.id);
			else if (wanted && !pending.has(wanted.id) && previous && wanted.updatedAt !== previous.updatedAt) await open(wanted.id, true);
			else if (!wanted && viewed) {
				viewed = ''; view = null; ++viewVersion;
				hideLink(); closeForm(); showCatalog(null); drawList();
			}
		} catch (err) {
			if (token === listVersion) setStatus(notice, 'error', message(err));
		}
	}
	async function mutate(action, values) {
		const key = values.providerId || 'add';
		if (pending.has(key)) return false;
		pending.add(key);
		const generation = viewVersion, editGeneration = editVersion;
		const target = action === 'provider_refresh' ? status : notice;
		setStatus(target, 'busy', action === 'provider_refresh' ? 'Обновляем серверы…' : 'Сохраняем изменения…');
		controls();
		listChanged();
		try {
			let result;
			try { result = await call(action, values); }
			catch (err) {
				if (err.code !== 'source_not_allowed' || !values.url || editGeneration !== editVersion) throw err;
				const host = new URL(values.url).hostname;
				if (!window.confirm('Разрешить загрузку подписки с домена «' + host + '»?')) {
					setStatus(notice, 'idle', 'Загрузка отменена.'); return false;
				}
				result = await call(action, { ...values, confirmHost: host });
			}
			if (editGeneration === editVersion && ['provider_add', 'provider_rename', 'provider_replace'].includes(action)) closeForm();
			const stillHere = generation === viewVersion;
			if (stillHere && result.providerId === viewed && Array.isArray(result.servers)) {
				++viewVersion;
				acceptView(result, action === 'provider_routing');
			}
			if (action === 'provider_remove' && viewed === key) {
				viewed = ''; view = null; ++viewVersion;
				hideLink(); closeForm(); showCatalog(null);
			}
			await loadList(action === 'provider_add' && stillHere ? result.providerId : undefined);
			if (action === 'provider_refresh' && viewed === key && !Array.isArray(result.servers)) await open(key, true);
			if (action !== 'provider_refresh' && (viewed === key || (stillHere && (action === 'provider_remove' || result.providerId === viewed))))
				setStatus(notice, 'ready', action === 'provider_remove' ? 'Подписка удалена.' : 'Изменения сохранены.');
			return true;
		} catch (err) {
			if (generation === viewVersion) {
				if (err.code === 'provider_in_use') blockedInUse = true;
				if (Array.isArray(err.dependencies)) dependenciesFromServer = err.dependencies;
				setStatus(target, 'error', message(err));
			}
			return false;
		} finally { pending.delete(key); controls(); listChanged(); }
	}
	function validateName() {
		const label = name.input.value.trim();
		const bytes = new TextEncoder().encode(label).length;
		const reason = bytes > nameByteLimit ? 'Название занимает ' + bytes + ' из ' + nameByteLimit + ' байт. Сократите его.'
			: (editing === 'rename' || label) && !validServerName(label) ? 'Введите название подписки без адреса и ключей.' : '';
		name.input.setCustomValidity(reason);
		nameError.textContent = reason;
		nameError.hidden = !reason;
		if (reason) name.input.setAttribute('aria-invalid', 'true');
		else name.input.removeAttribute('aria-invalid');
		return !reason;
	}
	name.input.addEventListener('input', validateName);
	form.addEventListener('submit', event => {
		event.preventDefault();
		if (submit.disabled) return;
		const label = name.input.value.trim();
		const link = subscriptionUrl(url.input.value.trim());
		if (editing !== 'replace' && !validateName()) {
			name.input.focus();
			name.input.reportValidity();
			return;
		}
		if (editing !== 'rename' && !link) {
			url.input.setAttribute('aria-invalid', 'true'); url.input.focus();
			setStatus(notice, 'error', 'Вставьте полную HTTPS-ссылку на подписку.'); return;
		}
		if (editing === 'add') mutate('provider_add', { url: link, ...(label ? { name: label } : {}) });
		else if (editing === 'rename') mutate('provider_rename', { providerId: editTarget, name: label });
		else if (editing === 'replace') mutate('provider_replace', { providerId: editTarget, url: link });
	});
	manage.addEventListener('toggle', () => { if (!manage.open) hideLink(); });
	return {
		node, open, loadList, get providers() { return registry; }, get viewed() { return viewed; },
		isPending: id => pending.has(id),
		saveRules: (id, values) => mutate('provider_routing', { providerId: id, ...values }),
		controls(connection, busy) {
			const redraw = active?.activeProviderId !== connection?.activeProviderId || active?.state !== connection?.state;
			if (connection && active !== connection) blockedInUse = false;
			active = connection; globalBusy = busy;
			if (redraw) drawList(); else controls();
		},
		conceal() { hideLink(); closeForm(); },
	};
}

return baseclass.extend({ create: subscriptionPanel });
