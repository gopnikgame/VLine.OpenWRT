'use strict';
'require view';

const PREFIX = 'vpn-routing-';
const SOURCE_LIMIT = 32;
const HAPP_LINK_LIMIT = 88 * 1024;
const GROUPS = [
	{ tag: 'block', title: 'Блокировка' },
	{ tag: 'proxy', title: 'Через VPN' },
	{ tag: 'direct', title: 'Напрямую' },
];
const RULE_KINDS = {
	domain: 'Домен и поддомены',
	full: 'Точное имя домена',
	regexp: 'Регулярное выражение',
	geosite: 'Группа доменов',
	geoip: 'Группа IP-адресов',
};
const EDITOR = { autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' };
const DNS_PROFILES = [
	{ id: 'dnscrypt', label: 'DNSCrypt' },
	{ id: 'yandex', label: 'Яндекс DNS · обычный' },
	{ id: 'adguard_doh', label: 'AdGuard · DoH', encrypted: true },
	{ id: 'adguard_dot', label: 'AdGuard · DoT', encrypted: true },
	{ id: 'adguard_doq', label: 'AdGuard · DoQ', encrypted: true },
	{ id: 'cloudflare_doh', label: 'Cloudflare · DoH', encrypted: true },
	{ id: 'cloudflare_dot', label: 'Cloudflare · DoT', encrypted: true },
	{ id: 'custom', label: 'Свой DNS-сервер' },
];
const DNS_ACTIONS = new Set(['dns_settings', 'check_dns', 'apply_dns']);
const SUBSCRIPTION_USER_AGENTS = [
	{ value: 'Happ/1.0', label: 'Happ' },
	{ value: 'VPN-Routing-OpenWrt/1.0', label: 'VPN Routing' },
];
const USER_AGENT_LIMIT = 128;
const USER_AGENT_HELP = 'Введите до 128 печатных символов ASCII. Пробелы допустимы внутри строки.';

function text(tag, className, value, attributes) {
	const node = E(tag, Object.assign({ class: className }, attributes));
	node.textContent = value;
	return node;
}

function setStatus(node, state, message) {
	if (node.dataset.state !== state)
		node.dataset.state = state;
	if (node.textContent !== message)
		node.textContent = message;
}

function field(name, label, options) {
	const id = PREFIX + name;
	const description = options.help ? text('p', 'vpn-routing-hint', options.help, { id: id + '-help' }) : null;
	const attributes = Object.assign({ id, class: 'vpn-routing-field' }, EDITOR);
	if (options.rows)
		attributes.rows = options.rows;
	else
		attributes.type = options.type || 'text';
	if (options.placeholder)
		attributes.placeholder = options.placeholder;
	if (description)
		attributes['aria-describedby'] = description.id;
	const input = E(options.rows ? 'textarea' : 'input', attributes);
	return {
		input,
		description,
		node: E('div', { class: 'vpn-routing-form-field' }, [
			text('label', 'vpn-routing-label', label, { for: id }),
			input,
			...(description ? [description] : []),
		]),
	};
}

function post(action, body, signal) {
	return fetch(L.url('admin', 'network', 'vpn-routing', action), {
		method: 'POST', body, signal, credentials: 'same-origin', mode: 'same-origin',
		cache: 'no-store', redirect: 'error',
	});
}

function validServerName(name, limit = 160) {
	return typeof name === 'string' && name.trim().length > 0 && name.length <= limit &&
		!name.includes('://') && !/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(name);
}

function validServerId(id) {
	return typeof id === 'string' && /^[a-zA-Z0-9_.-]{1,128}$/.test(id);
}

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

async function copyField(input, button, feedback, label) {
	const value = input.value;
	if (!value)
		return;
	let copied = false;
	try {
		if (navigator.clipboard?.writeText) {
			await navigator.clipboard.writeText(value);
			copied = true;
		}
	} catch {
		// Keep manual copying available when the browser denies clipboard access.
	}
	if (input.value !== value)
		return;
	if (!copied) {
		input.focus();
		input.select();
		try {
			copied = document.execCommand('copy');
		} catch {
			// The selected field is still available for manual copying.
		}
		if (copied)
			button.focus();
	}
	feedback.textContent = copied ? label + ' скопирован.' : label + ' выделен. Скопируйте его вручную.';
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

function readFailover(value) {
	if (value === undefined)
		return null;
	if (!value || !validServerId(value.revision) || typeof value.enabled !== 'boolean' ||
	    typeof value.autoReturn !== 'boolean' || !Array.isArray(value.servers) ||
	    value.servers.length < 2 || value.servers.length > 4 ||
	    !['idle', 'monitoring', 'standby', 'unavailable', 'paused'].includes(value.state))
		throw new Error('invalid failover settings');
	const ids = new Set();
	for (const server of value.servers) {
		if (!server || !validServerId(server.id) || !validServerName(server.name) ||
		    typeof server.available !== 'boolean' || ids.has(server.id))
			throw new Error('invalid failover server');
		ids.add(server.id);
	}
	return value;
}

function failoverPanel(save) {
	const title = PREFIX + 'failover-title';
	const help = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'failover-help' });
	const status = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'failover-status', role: 'status', 'aria-atomic': 'true' });
	const state = text('span', 'vpn-routing-hint', '');
	const primary = 'Основной сервер';
	const fields = [primary, 'Первый резерв', 'Второй резерв', 'Третий резерв'].map((label, index) => {
		const id = PREFIX + 'failover-server-' + index;
		const select = E('select', { id, class: 'vpn-routing-field vpn-routing-server-select',
			'aria-describedby': help.id + ' ' + status.id });
		if (index < 2)
			select.required = true;
		return { select, node: E('div', { class: 'vpn-routing-form-field' }, [
			text('label', 'vpn-routing-label', label, { for: id }), select,
		]) };
	});
	const autoReturn = E('input', { type: 'checkbox', id: PREFIX + 'failover-return' });
	const apply = text('button', 'vpn-routing-button vpn-routing-primary', 'Включить авторезерв', { type: 'submit' });
	const disable = text('button', 'vpn-routing-button', 'Выключить авторезерв', { type: 'button', hidden: '' });
	const reset = text('button', 'vpn-routing-button', 'Сбросить правки', { type: 'button', hidden: '' });
	const form = E('form', { class: 'vpn-routing-advanced-body', novalidate: '', 'aria-labelledby': title }, [
		help, ...fields.map(field => field.node),
		E('label', { class: 'vpn-routing-toggle-option' }, [
			autoReturn, text('span', '', 'Возвращаться на основной сервер'),
		]),
		E('div', { class: 'vpn-routing-actions' }, [apply, disable, reset]), status,
	]);
	const node = E('details', { class: 'vpn-routing-advanced', hidden: '' }, [
		E('summary', { id: title }, [document.createTextNode('Авторезерв'), state]), form,
	]);
	const selected = () => fields.map(({ select }) => select.value || '');
	let settings = null;
	let catalog = new Map();
	let snapshot;
	let draftRevision;
	let dirty = false;
	let ready = false;
	let savedSubscription = false;
	let busy = false;

	function renderChoices(values) {
		for (const [index, { select }] of fields.entries()) {
			const id = values[index] || '';
			const options = [E('option', { value: '' }, index < 2 ? 'Выберите сервер' : 'Без резерва')];
			for (const [key, server] of catalog)
				options.push(E('option', { value: key }, server.name));
			if (id && !catalog.has(id)) {
				const name = settings?.servers.find(server => server.id === id)?.name || 'Сервер';
				options.push(E('option', { value: id, disabled: '' }, name + ' · отсутствует в списке'));
			}
			select.replaceChildren(...options);
			select.value = id;
		}
	}

	function updateActions() {
		const enabled = settings?.enabled === true;
		const changed = dirty && draftRevision !== settings?.revision;
		const locked = busy || !ready;
		const canChoose = catalog.size >= 2 && Boolean(snapshot);
		node.hidden = !settings && catalog.size < 2;
		state.textContent = enabled ? ' · включён' : '';
		help.textContent = changed ? 'Настройки изменились. Сбросьте правки, чтобы загрузить сохранённый список.'
			: !canChoose ? 'Загрузите подписку или добавьте ручной резерв, чтобы получить два сервера.'
			: !savedSubscription ? 'Сначала подключитесь через подписку, чтобы сохранить её на роутере.'
			: 'При сбое VPN Routing проверяет резервные серверы по порядку.';
		for (const { select } of fields)
			select.disabled = locked;
		autoReturn.disabled = locked;
		apply.disabled = locked || changed || !canChoose || !savedSubscription;
		apply.textContent = enabled ? 'Сохранить авторезерв' : 'Включить авторезерв';
		disable.hidden = !enabled;
		disable.disabled = locked;
		reset.hidden = !dirty;
		reset.disabled = locked;
	}

	function loadSettings() {
		dirty = false;
		draftRevision = settings?.revision;
		autoReturn.checked = settings?.autoReturn === true;
		for (const { select } of fields)
			select.removeAttribute('aria-invalid');
		renderChoices(settings?.servers.map(server => server.id) || []);
		updateActions();
	}

	form.addEventListener('change', () => {
		dirty = true;
		for (const { select } of fields)
			select.removeAttribute('aria-invalid');
		setStatus(status, 'idle', '');
		updateActions();
	});
	form.addEventListener('submit', event => {
		event.preventDefault();
		if (apply.disabled)
			return;
		const ids = selected();
		const seen = new Set();
		for (const [index, id] of ids.entries()) {
			let error;
			if (!id && index < 2)
				error = 'Выберите основной сервер и первый резерв.';
			else if (id && !catalog.has(id))
				error = 'Выберите сервер из текущего списка.';
			else if (id && seen.has(id))
				error = 'Выберите разные серверы.';
			if (error) {
				const { select } = fields[index];
				select.setAttribute('aria-invalid', 'true');
				setStatus(status, 'error', error);
				select.focus();
				return;
			}
			if (id)
				seen.add(id);
		}
		save({
			enabled: '1', autoReturn: autoReturn.checked ? '1' : '0', servers: ids.filter(Boolean).join(' '),
			snapshot, ...(draftRevision ? { revision: draftRevision } : {}),
		});
	});
	disable.addEventListener('click', () => {
		if (!disable.disabled && settings?.enabled)
			save({ enabled: '0', revision: settings.revision });
	});
	reset.addEventListener('click', () => {
		loadSettings();
		setStatus(status, 'idle', '');
		fields[0].select.focus();
	});

	return {
		node, status,
		setCatalog(servers, listSnapshot) {
			const values = selected();
			catalog = servers;
			snapshot = listSnapshot;
			renderChoices(values);
			updateActions();
		},
		setSettings(plan, committed) {
			const revisionChanged = settings?.revision !== plan?.revision;
			settings = plan;
			if (committed || (!dirty && revisionChanged))
				loadSettings();
			else
				updateActions();
		},
		setAvailability(confirmed, working, hasSavedSubscription) {
			ready = confirmed;
			busy = working;
			savedSubscription = hasSavedSubscription;
			updateActions();
		},
		get editing() {
			return fields.some(({ select }) => document.activeElement === select);
		},
	};
}

function connectionPanel() {
	const subscriptionHelp = 'Вставьте HTTPS-ссылку на подписку VLESS или Hysteria2. После сохранения она обновляется каждые 6 часов.';
	const url = field('subscription-url', 'Ссылка подписки', {
		type: 'password', placeholder: 'https://…',
		help: subscriptionHelp,
	});
	url.input.inputMode = 'url';
	url.input.maxLength = 8192;
	const card = subscriptionCard();
	const getServers = text('button', 'vpn-routing-button', 'Получить серверы', {
		id: PREFIX + 'get-servers', type: 'submit',
	});
	const revealInput = text('button', 'vpn-routing-button', 'Показать ввод', {
		type: 'button', 'aria-controls': url.input.id, 'aria-pressed': 'false', hidden: '',
	});
	const cancelEdit = text('button', 'vpn-routing-button', 'Отмена', { type: 'button', hidden: '' });
	const storedLink = text('code', 'vpn-routing-subscription-link', '', { id: PREFIX + 'stored-link', hidden: '' });
	const revealLink = text('button', 'vpn-routing-button', 'Показать ссылку', {
		type: 'button', 'aria-controls': storedLink.id, 'aria-expanded': 'false',
	});
	const replaceLink = text('button', 'vpn-routing-button', 'Заменить подписку', { type: 'button' });
	const linkFeedback = text('p', 'vpn-routing-hint vpn-routing-copy-feedback', '', { role: 'status' });
	const removeSubscription = text('button', 'vpn-routing-button', 'Удалить подписку', {
		id: PREFIX + 'remove-subscription', type: 'button', hidden: '',
	});
	const manageSubscription = E('details', { class: 'vpn-routing-advanced', hidden: '' }, [
		text('summary', '', 'Управление подпиской'),
		E('div', { class: 'vpn-routing-advanced-body' }, [
			E('div', { class: 'vpn-routing-actions' }, [revealLink, replaceLink, removeSubscription]), storedLink, linkFeedback,
		]),
	]);
	const reserveName = field('reserve-name', 'Название сервера', { placeholder: 'Мой сервер' });
	reserveName.input.required = true;
	reserveName.input.maxLength = 160;
	const reserveLink = field('reserve-link', 'Ссылка VLESS', { type: 'password', placeholder: 'vless://…' });
	reserveLink.input.required = true;
	reserveLink.input.maxLength = 8192;
	const saveReserve = text('button', 'vpn-routing-button', 'Сохранить сервер', {
		id: PREFIX + 'save-reserve', type: 'submit', disabled: '',
	});
	const removeReserve = text('button', 'vpn-routing-button', 'Удалить сервер', {
		id: PREFIX + 'remove-reserve', type: 'button', hidden: '',
	});
	const reserveHint = text('p', 'vpn-routing-hint', '');
	const reserveStatus = text('p', 'vpn-routing-hint', '', {
		id: PREFIX + 'reserve-status', role: 'status', 'aria-atomic': 'true',
	});
	const reserveForm = E('form', { class: 'vpn-routing-advanced-body vpn-routing-connection-form', novalidate: '',
		'aria-labelledby': PREFIX + 'reserve-title' }, [
		reserveHint, reserveName.node, reserveLink.node,
		E('div', { class: 'vpn-routing-actions' }, [saveReserve, removeReserve]), reserveStatus,
	]);
	const reserveRouting = field('reserve-routing', 'Маршрутизация Happ', {
		rows: 2, placeholder: 'happ://routing/onadd/…', help: 'Вставьте ссылку Happ или Base64 профиля для этого сервера.',
	});
	reserveRouting.input.maxLength = HAPP_LINK_LIMIT;
	const saveReserveRouting = text('button', 'vpn-routing-button', 'Сохранить правила', {
		id: PREFIX + 'save-reserve-routing', type: 'submit', disabled: '',
	});
	const removeReserveRouting = text('button', 'vpn-routing-button', 'Удалить правила', {
		id: PREFIX + 'remove-reserve-routing', type: 'button', hidden: '',
	});
	const reserveRoutingStatus = text('p', 'vpn-routing-hint', '', {
		id: PREFIX + 'reserve-routing-status', role: 'status', 'aria-atomic': 'true',
	});
	const reserveRoutingForm = E('form', { class: 'vpn-routing-advanced-body vpn-routing-connection-form', hidden: '',
		'aria-label': 'Правила сервера по ссылке' }, [
		reserveRouting.node, E('div', { class: 'vpn-routing-actions' }, [saveReserveRouting, removeReserveRouting]), reserveRoutingStatus,
	]);
	const reserveEditor = E('details', { class: 'vpn-routing-advanced' }, [
		text('summary', '', 'Сервер по ссылке VLESS', { id: PREFIX + 'reserve-title' }), reserveForm, reserveRoutingForm,
	]);
	const failover = failoverPanel(values => requestConnection('save_failover', values));
	const checkAll = text('button', 'vpn-routing-button', 'Проверить все', {
		id: PREFIX + 'check-all', type: 'button', title: 'Проверить каждый сервер через HTTP HEAD',
	});
	const check = text('button', 'vpn-routing-button', 'Проверить выбранный', {
		id: PREFIX + 'check-server', type: 'button', title: 'Проверить выбранный сервер через HTTP HEAD',
	});
	const connect = text('button', 'vpn-routing-button vpn-routing-primary', 'Подключить', {
		id: PREFIX + 'connect', type: 'button', 'aria-describedby': PREFIX + 'connect-help',
	});
	const serverList = E('div', {
		id: PREFIX + 'server-list', class: 'vpn-routing-server-list', role: 'radiogroup',
		'aria-labelledby': PREFIX + 'server-title',
	});
	const probeProgress = text('p', 'vpn-routing-hint vpn-routing-probe-progress', '', { role: 'status', hidden: '' });
	const routeHint = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'subscription-rules-help' });
	const routeSource = E('select', {
		id: PREFIX + 'subscription-rules', class: 'vpn-routing-field vpn-routing-server-select',
		'aria-describedby': routeHint.id,
	});
	const routeChoice = E('div', { class: 'vpn-routing-form-field', hidden: '' }, [
		text('label', 'vpn-routing-label', 'Правила маршрутизации', { for: routeSource.id }), routeSource, routeHint,
	]);
	const controls = E('div', { class: 'vpn-routing-server-controls', hidden: '' }, [
		E('div', { class: 'vpn-routing-section-heading' }, [
			text('h3', '', 'Серверы', { id: PREFIX + 'server-title' }), checkAll,
		]),
		serverList, probeProgress, routeChoice,
	]);
	const listStatus = text('p', 'vpn-routing-hint', '', {
		id: PREFIX + 'server-status', role: 'status',
	});
	const connectHelp = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'connect-help' });
	const status = text('p', 'vpn-routing-status', 'Уточняем состояние…', {
		id: PREFIX + 'connection-status', role: 'status', 'aria-atomic': 'true', 'data-state': 'busy',
	});
	const serverName = text('p', 'vpn-routing-connection-name', '', { hidden: '' });
	const failoverStatus = text('p', 'vpn-routing-hint', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const notice = text('p', 'vpn-routing-hint', '', { role: 'status', hidden: '' });
	const refresh = text('button', 'vpn-routing-button', 'Обновить', { type: 'button', 'aria-label': 'Обновить статус подключения' });
	const form = E('form', { class: 'vpn-routing-connection-form', novalidate: '', 'aria-labelledby': PREFIX + 'subscription-title' }, [
		text('h2', '', 'Подписка', { id: PREFIX + 'subscription-title' }),
		card.node, url.node, E('div', { class: 'vpn-routing-actions' }, [getServers, revealInput, cancelEdit]), listStatus, manageSubscription,
	]);
	const sources = E('section', { class: 'vpn-routing-pane', 'aria-label': 'Источники подключения' }, [
		form, reserveEditor, controls,
		E('div', { class: 'vpn-routing-actions' }, [connect, check]), connectHelp, failover.node, notice,
	]);
	const result = E('section', { class: 'vpn-routing-pane vpn-routing-result', 'aria-labelledby': PREFIX + 'connection-title' }, [
		E('div', { class: 'vpn-routing-section-heading' }, [
			text('h2', '', 'Статус подключения', { id: PREFIX + 'connection-title' }), refresh,
		]),
		status, serverName, failoverStatus,
	]);
	const node = E('div', { class: 'vpn-routing-workbench' }, [sources, result]);

	let connection = null;
	let confirmed = false;
	let active = '';
	let refreshPending = false;
	let refreshTimer;
	let failoverTimer;
	let hasSubscription = false;
	let loadedSubscription = false;
	let editingLink = false;
	let draftUrl = '';
	let linkRequest = null;
	let subscriptionServers = null;
	let routeHelp = '';
	let reserve = null;
	let selected = '';
	let rows = new Map();
	let scan = null;
	const failures = new Map(Object.entries({
		invalid_url: 'Нужна ссылка HTTPS на стандартном порту, без имени пользователя и пароля.',
		source_not_allowed: 'Источник подписки не подтверждён. Проверьте домен ссылки.',
		subscription_unavailable: 'Источник подписки не ответил. Проверьте ссылку и повторите запрос.',
		subscription_missing: 'Подписка не найдена. Обновите статус или добавьте ссылку заново.',
		unsupported_subscription: 'Проверьте формат профилей и User-Agent в разделе «Настройки → Подписка».',
		hwid_limit_reached: 'Достигнут лимит устройств для этой подписки. Освободите место в списке устройств или обратитесь в поддержку.',
		hwid_rejected: 'Сервис подписки отклонил HWID роутера. Проверьте ссылку или обратитесь в поддержку.',
		hwid_unavailable: 'HWID роутера недоступен. Проверьте идентификатор во вкладке «Настройки».',
		subscription_busy: 'Сначала отключите VPN Routing, чтобы изменить подписку.',
		reserve_busy: 'Отключите VPN Routing или переключитесь на другой сервер, чтобы изменить ссылку или правила Happ.',
		invalid_reserve_name: 'Укажите короткое название без ссылок и ключей.',
		failover_invalid: 'Проверьте основной сервер и порядок резервов.',
		failover_unavailable: 'Подключитесь через сохранённую подписку и повторите настройку авторезерва.',
		stale_snapshot: 'Список изменился. Обновите статус и повторите действие.',
		connection_changed: 'Активное подключение изменилось. Уточните выбор и повторите.',
		capture_not_configured: 'Выберите локальную сеть во вкладке «Настройки».',
		capture_policy: 'Проверьте параметры выделенной сети VPN Routing.',
		capture_conflict: 'Обнаружен конфликт с другими правилами или службами.',
		capture_unavailable: 'Перехват VPN Routing недоступен. Проверьте зависимости на роутере.',
		guard_conflict: 'Обнаружен конфликт правил защиты от прямого выхода.',
		guard_failed: 'Не удалось применить защиту от прямого выхода.',
		policy_invalid: 'Проверьте настройки VPN Routing на роутере.',
		dependency_missing: 'На роутере отсутствует один из компонентов VPN Routing.',
		invalid_server: 'Параметры выбранного сервера не поддерживаются.',
		operation_pending: 'Операция ещё выполняется. Обновите статус через несколько секунд.',
		check_failed: 'Сервер не прошёл контрольный HTTP HEAD.',
		memory_pressure: 'Операция отложена. На роутере мало свободной памяти для проверки.',
		rollback_failed: 'Подключение не удалось. Отключите VPN Routing для завершения отката.',
		disconnect_failed: 'Отключение не подтверждено. Обновите статус и повторите.',
		storage_error: 'Не удалось надёжно сохранить состояние VPN Routing на роутере.',
		routing_choice_required: 'Подписка содержит несколько форматов правил. Выберите Happ или INCY.',
		routing_missing: 'Выбранные правила отсутствуют в подписке. Получите серверы заново и проверьте источник.',
		routing_ambiguous: 'Подписка содержит разные профили одного формата. Уточните профиль у поставщика.',
		routing_invalid: 'Профиль маршрутизации не прошёл проверку. Прежние правила сохранены.',
		routing_download: 'Не удалось загрузить профиль правил. Повторите подключение позже.',
		routing_assets_download: 'Не удалось скачать базы маршрутизации. Прежние правила сохранены.',
		routing_assets_invalid: 'Базы маршрутизации не прошли проверку. Прежние правила сохранены.',
		routing_assets: 'Проверьте сохранённые базы маршрутизации на роутере.',
		routing_check_failed: 'Xray отклонил правила маршрутизации. Прежние правила сохранены.',
		too_large: 'Профиль слишком большой для импорта.',
	}));

	function switching() {
		return connection?.state === 'connected' && rows.has(selected) && selected !== connection.serverId;
	}

	function canRemoveSubscription() {
		return confirmed && hasSubscription && (connection.state === 'disconnected'
			|| (connection.activeSource === 'reserve' && ['connected', 'restoring'].includes(connection.state)));
	}

	function reserveInUse() {
		return connection?.activeSource === 'reserve' && connection.state !== 'disconnected';
	}

	function updateActions() {
		const running = connection && connection.state !== 'disconnected';
		const subscriptionLocked = running && (connection.activeSource !== 'reserve' || connection.hasSavedSubscription);
		const change = switching();
		const busy = active !== '' || scan !== null;
		const subscriptionSelected = rows.has(selected) && selected !== reserve?.id;
		const savedRules = subscriptionServers?.routingSource;
		routeChoice.hidden = !subscriptionSelected || (!subscriptionServers?.routingSources?.length && (!savedRules || savedRules === 'none'));
		routeSource.disabled = busy || Boolean(running && !change);
		routeHint.textContent = running && !change
			? subscriptionServers?.hasManualRouting ? 'Используется ручной профиль. Для изменения правил отключите VPN.'
				: routeSource.value === 'none' ? 'Правила подписки отключены. Для изменения отключите VPN.'
				: 'Для изменения правил отключите VPN. Выбранный профиль обновляется вместе с подпиской.' : routeHelp;
		const chooseRules = !routeChoice.hidden && !routeSource.value && !subscriptionServers.hasManualRouting;
		getServers.disabled = busy || (editingLink && Boolean(subscriptionLocked));
		getServers.textContent = hasSubscription && !editingLink ? 'Обновить подписку' : 'Получить серверы';
		manageSubscription.hidden = !hasSubscription || editingLink;
		url.node.hidden = hasSubscription && !editingLink;
		revealInput.hidden = url.node.hidden || !url.input.value;
		revealInput.disabled = busy;
		cancelEdit.hidden = !hasSubscription || (!editingLink && !(draftUrl && connection?.hasSavedSubscription));
		cancelEdit.textContent = editingLink ? 'Отмена' : 'Отменить замену';
		cancelEdit.disabled = busy;
		replaceLink.hidden = Boolean(subscriptionLocked) || editingLink;
		replaceLink.disabled = busy || !confirmed;
		revealLink.disabled = busy || !confirmed;
		removeSubscription.hidden = !canRemoveSubscription();
		removeSubscription.disabled = busy;
		url.input.readOnly = busy || Boolean(subscriptionLocked);
		url.description.textContent = !subscriptionLocked ? subscriptionHelp
			: connection.activeSource === 'reserve' ? 'Для смены подписки удалите сохранённый источник.'
			: 'Для смены подписки сначала отключите VPN Routing.';
		const reserveLocked = reserveInUse();
		reserveName.input.readOnly = reserveLink.input.readOnly = busy || reserveLocked;
		saveReserve.disabled = busy || !confirmed || reserveLocked;
		removeReserve.hidden = !reserve;
		removeReserve.disabled = saveReserve.disabled;
		reserveHint.textContent = reserveLocked ? failures.get('reserve_busy')
			: reserve ? 'Чтобы заменить сервер, вставьте новую ссылку VLESS.'
			: 'Добавьте сервер VLESS для подключения без подписки или для авторезерва.';
		reserveRoutingForm.hidden = !reserve;
		reserveRouting.input.readOnly = busy || reserveLocked;
		reserveRouting.description.textContent = reserve?.hasRouting
			? 'Профиль Happ сохранён для этого сервера.'
			: 'Вставьте ссылку Happ или Base64 профиля для этого сервера.';
		saveReserveRouting.disabled = saveReserve.disabled || !reserve;
		removeReserveRouting.hidden = !reserve?.hasRouting;
		removeReserveRouting.disabled = saveReserveRouting.disabled;
		check.hidden = !rows.size;
		check.disabled = busy || !rows.has(selected);
		checkAll.disabled = scan ? scan.cancelled : busy || !rows.size;
		checkAll.textContent = scan ? 'Остановить проверку' : 'Проверить все';
		connect.disabled = busy || !confirmed || ((!running || change) && (chooseRules || editingLink))
			|| (!running && (!rows.has(selected) || connection.canConnect === false));
		connect.textContent = running && !change ? 'Отключить' : 'Подключить';
		connect.classList.toggle('vpn-routing-primary', !running || change);
		refresh.disabled = busy;
		failover.setAvailability(confirmed, busy, connection?.hasSavedSubscription === true);
		connectHelp.textContent = change ? 'Выбранный сервер заменит текущий после проверки.'
			: connection?.state === 'connected' ? 'Для смены сервера выберите другую строку.'
			: running ? 'Кнопка «Отключить» отменит восстановление подключения.'
			: failures.get(connection?.runtimeReason) || 'Кнопка «Подключить» сохраняет и применяет параметры VPN Routing.';
		for (const [id, row] of rows) {
			const isActive = confirmed && connection.state === 'connected' && connection.serverId === id;
			row.input.checked = id === selected;
			row.input.disabled = active !== '' && active !== 'probe';
			row.node.dataset.selected = String(row.input.checked);
			row.badge.hidden = !isActive;
			row.input.setAttribute('aria-describedby', [row.source?.id, row.result.id, isActive && row.badge.id].filter(Boolean).join(' '));
		}
	}

	function updateConnection() {
		const connected = confirmed && connection.state === 'connected';
		const degraded = confirmed && connection.state === 'degraded';
		const restoring = confirmed && connection.state === 'restoring';
		const label = connected ? 'Подключено' : degraded ? 'Сбой подключения'
			: restoring ? 'Восстановление подключения' : 'Отключено';
		setStatus(status, connected ? 'ready' : restoring ? 'busy' : confirmed && !degraded ? 'idle' : 'error',
			confirmed ? label : 'Статус не подтверждён');
		serverName.textContent = connected ? 'Активный сервер — ' + connection.serverName
			: degraded || restoring ? 'Последний сервер — ' + connection.serverName : '';
		serverName.hidden = !serverName.textContent;
		const plan = confirmed && connection.failover;
		failoverStatus.hidden = !plan?.enabled;
		if (plan?.enabled) {
			const primary = plan.servers[0];
			const main = 'Основной — ' + primary.name + (primary.available ? '.' : ' (отсутствует в списке).');
			const detail = {
				standby: ' Сейчас работает резервный сервер.',
				unavailable: ' Серверы авторезерва недоступны.',
				paused: ' Авторезерв ждёт подключения к серверу из списка.',
			}[plan.state] || '';
			setStatus(failoverStatus, plan.state, main + detail);
		}
	}

	function updateProbe(id, state, label, detail) {
		const row = rows.get(id);
		setStatus(row.result, state, label);
		row.result.title = detail || '';
	}

	function renderServers(preferred, fallback) {
		const entries = subscriptionServers?.servers.map(server => ({ ...server, snapshot: subscriptionServers.snapshot })) || [];
		if (reserve)
			entries.push(reserve);
		const next = new Map();
		for (const server of entries) {
			const existing = rows.get(server.id);
			if (existing?.snapshot === server.snapshot && existing.name === server.name) {
				next.set(server.id, existing);
				continue;
			}
			const name = text('bdi', 'vpn-routing-server-name', server.name, { id: PREFIX + 'name-' + server.id });
			const result = text('span', 'vpn-routing-server-result', 'Не проверен', { id: PREFIX + 'head-' + server.id });
			const badge = text('span', 'vpn-routing-server-active', 'Активный', { id: PREFIX + 'active-' + server.id, hidden: '' });
			const source = server === reserve ? text('span', 'vpn-routing-server-source', 'По ссылке', { id: PREFIX + 'source-' + server.id }) : null;
			const input = E('input', {
				type: 'radio', name: PREFIX + 'server', value: server.id, 'aria-labelledby': name.id,
			});
			const row = E('label', { class: 'vpn-routing-server-row' }, [
				input, E('span', { class: 'vpn-routing-server-identity' }, [name, ...(source ? [source] : []), badge]), result,
			]);
			input.addEventListener('change', () => {
				if (input.checked) {
					selected = server.id;
					updateActions();
				}
			});
			next.set(server.id, { input, node: row, result, badge, source, name: server.name, snapshot: server.snapshot });
		}
		rows = next;
		failover.setCatalog(rows, subscriptionServers?.snapshot);
		selected = rows.has(preferred) ? preferred : rows.has(fallback) ? fallback
			: connection && connection.state !== 'disconnected' ? '' : rows.keys().next().value || '';
		serverList.replaceChildren(...Array.from(rows.values(), row => row.node));
		probeProgress.hidden = true;
		controls.hidden = !rows.size;
		updateActions();
	}

	function setServers(data, preferred, fallback) {
		if (data) {
			if (!validServerId(data.snapshot) || !Array.isArray(data.servers) || data.servers.length > 256)
				throw new Error('invalid subscription');
			const ids = new Set();
			for (const server of data.servers) {
				if (!server || !validServerId(server.id) || !validServerName(server.name) || ids.has(server.id) || server.id === reserve?.id)
					throw new Error('invalid server');
				ids.add(server.id);
			}
			const formats = data.routingSources || [];
			if (!Array.isArray(formats) || formats.length > 2 || new Set(formats).size !== formats.length ||
			    formats.some(source => !['happ', 'incy'].includes(source)) ||
			    (data.routingSource !== undefined && !['happ', 'incy', 'none'].includes(data.routingSource)) ||
			    (data.hasManualRouting !== undefined && typeof data.hasManualRouting !== 'boolean'))
				throw new Error('invalid subscription routing');
			data.routingSources = formats;
		}
		const previousChoice = data?.snapshot === subscriptionServers?.snapshot &&
			data?.hasManualRouting === subscriptionServers?.hasManualRouting && data?.routingSource === subscriptionServers?.routingSource
			? routeSource.value : null;
		const formats = data?.routingSources || [];
		const missing = data?.routingSource && data.routingSource !== 'none' && !formats.includes(data.routingSource);
		routeSource.replaceChildren(
			...(data?.hasManualRouting || missing || formats.length > 1 ? [E('option', { value: '' },
				data?.hasManualRouting ? 'Сохранённые вручную правила' : 'Выберите формат правил')] : []),
			...formats.map(source => E('option', { value: source }, source === 'happ' ? 'Из подписки · Happ' : 'Из подписки · INCY')),
			E('option', { value: 'none' }, 'Весь трафик через VPN'),
		);
		routeSource.value = previousChoice ?? (data?.hasManualRouting ? '' : data?.routingSource ?? (formats.length === 1 ? formats[0] : ''));
		routeHelp = missing ? 'Сохранённый формат больше не передаётся. Выберите другой формат или весь трафик через VPN.'
			: data?.hasManualRouting ? 'Используется сохранённый вручную профиль. Для замены выберите правила подписки.'
			: formats.length > 1 ? 'Выберите один формат. Его правила загрузятся и сохранятся при подключении.'
			: 'Правила из подписки загрузятся при подключении и будут обновляться вместе с ней.';
		subscriptionServers = data;
		card.update(data);
		renderServers(preferred, fallback);
		setStatus(listStatus, 'idle', data?.savedOnly ? 'Сохранённый сервер подписки.'
			: data?.servers.length ? 'Серверов в подписке: ' + data.servers.length
			: data ? 'В подписке нет поддерживаемых серверов.' : '');
	}

	function setConnection(data, preferReserve, committedFailover) {
		if (data.state !== 'disconnected' &&
		    (!['connected', 'degraded', 'restoring'].includes(data.state) ||
		     !validServerId(data.serverId) || !validServerName(data.serverName)))
			throw new Error('invalid connection state');
		const saved = data.reserve;
		if (saved && (!validServerId(saved.id) || !validServerId(saved.snapshot) || !validServerName(saved.name)
		    || (saved.hasRouting !== undefined && saved.hasRouting !== true)
		    || subscriptionServers?.servers.some(server => server.id === saved.id)))
			throw new Error('invalid reserve');
		data.failover = readFailover(data.failover);
		if ((!selected || selected === connection?.serverId) && rows.has(data.serverId))
			selected = data.serverId;
		connection = data;
		confirmed = true;
		if (typeof data.hasSubscription === 'boolean')
			hasSubscription = data.hasSubscription;
		else if (data.subscription)
			hasSubscription = true;
		if (reserve?.snapshot !== saved?.snapshot) {
			reserve = saved ? { id: saved.id, snapshot: saved.snapshot, name: saved.name } : null;
			reserveName.input.value = reserve?.name || '';
			reserveLink.input.value = '';
			reserveRouting.input.value = '';
			setStatus(reserveRoutingStatus, 'idle', '');
			renderServers(preferReserve ? reserve?.id : selected, data.serverId);
		}
		if (reserve)
			reserve.hasRouting = saved.hasRouting === true;
		failover.setSettings(data.failover, committedFailover);
		updateConnection();
	}

	function refreshWhileRestoring() {
		refreshTimer = window.setTimeout(() => {
			if (!node.isConnected)
				return;
			if (active || scan)
				refreshPending = true;
			else
				requestConnection('status');
		}, 4000);
	}

	function scheduleFailoverStatus() {
		window.clearTimeout(failoverTimer);
		if (!connection?.failover?.enabled || connection.state === 'disconnected')
			return;
		failoverTimer = window.setTimeout(() => {
			if (!node.isConnected)
				return;
			if (active || scan || document.hidden || failover.editing)
				scheduleFailoverStatus();
			else
				requestConnection('status', {}, true);
		}, 15000);
	}

	function setProbe(id, data) {
		if (data.serverId !== id || data.method !== 'HEAD')
			throw new Error('invalid probe');
		const { httpCode, elapsedMs } = data;
		if (data.result === 'response' && Number.isInteger(httpCode) && httpCode >= 200 && httpCode <= 599 &&
		    Number.isInteger(elapsedMs) && elapsedMs >= 0 && elapsedMs <= 15000) {
			const ok = httpCode < 300;
			updateProbe(id, ok ? 'ready' : 'error', ok ? 'Доступен' : 'Недоступен',
				'HTTP ' + httpCode + ' · ' + elapsedMs + '\u00a0мс');
		} else if (data.result === 'timeout' || data.result === 'unreachable') {
			updateProbe(id, 'error', 'Недоступен', data.result === 'timeout' ? 'Время ожидания истекло' : 'Нет HTTP-ответа');
		} else {
			throw new Error('invalid probe result');
		}
	}

	function clearUrlError() {
		url.input.removeAttribute('aria-invalid');
		url.input.setAttribute('aria-describedby', url.description.id);
	}

	function setInputVisibility(visible) {
		url.input.type = visible ? 'text' : 'password';
		revealInput.textContent = visible ? 'Скрыть ввод' : 'Показать ввод';
		revealInput.setAttribute('aria-pressed', String(visible));
	}

	function hideLink() {
		linkRequest?.abort();
		linkRequest = null;
		storedLink.textContent = '';
		storedLink.hidden = true;
		revealLink.textContent = 'Показать ссылку';
		revealLink.setAttribute('aria-expanded', 'false');
		linkFeedback.textContent = '';
	}

	function resetLinkEditor() {
		url.input.value = '';
		editingLink = false;
		clearUrlError();
		setInputVisibility(false);
	}

	function clearSubscription() {
		hideLink();
		manageSubscription.open = false;
		draftUrl = '';
		loadedSubscription = false;
		resetLinkEditor();
		setServers(null, selected, connection?.serverId);
	}

	function finishRemoval() {
		clearSubscription();
		setStatus(listStatus, 'idle', 'Подписка удалена. Вставьте новую ссылку HTTPS.');
		url.input.focus();
	}

	url.input.addEventListener('input', () => {
		if (active || scan)
			return;
		clearUrlError();
		updateActions();
	});
	revealInput.addEventListener('click', () => setInputVisibility(url.input.type === 'password'));
	replaceLink.addEventListener('click', () => {
		hideLink();
		manageSubscription.open = false;
		editingLink = true;
		updateActions();
		url.input.focus();
	});
	cancelEdit.addEventListener('click', () => {
		if (!editingLink) {
			hideLink();
			requestConnection('subscription', { saved: '1' });
			return;
		}
		resetLinkEditor();
		setStatus(listStatus, 'idle', subscriptionServers?.savedOnly ? 'Сохранённый сервер подписки.'
			: subscriptionServers?.servers.length ? 'Серверов в подписке: ' + subscriptionServers.servers.length : '');
		updateActions();
		getServers.focus();
	});
	manageSubscription.addEventListener('toggle', () => {
		if (!manageSubscription.open)
			hideLink();
	});
	revealLink.addEventListener('click', async () => {
		if (linkRequest || !storedLink.hidden) {
			hideLink();
			return;
		}
		const show = value => {
			storedLink.textContent = value;
			storedLink.hidden = false;
			revealLink.textContent = 'Скрыть ссылку';
			revealLink.setAttribute('aria-expanded', 'true');
			linkFeedback.textContent = '';
		};
		if (draftUrl) {
			show(draftUrl);
			return;
		}
		const controller = new AbortController();
		linkRequest = controller;
		linkFeedback.textContent = 'Получаем ссылку…';
		const timeout = window.setTimeout(() => controller.abort(), 8000);
		try {
			if (!L.env.token)
				throw new Error('no session');
			const reply = await post('subscription_link', new URLSearchParams({ token: L.env.token }), controller.signal);
			const data = await reply.json();
			const value = reply.ok && data?.ok === true && subscriptionUrl(data.url);
			if (!value)
				throw new Error('invalid subscription link');
			if (linkRequest === controller && manageSubscription.open && node.isConnected)
				show(value);
		} catch {
			if (linkRequest === controller && manageSubscription.open)
				linkFeedback.textContent = 'Не удалось получить ссылку. Обновите статус и повторите.';
		} finally {
			window.clearTimeout(timeout);
			if (linkRequest === controller)
				linkRequest = null;
		}
	});

	const actions = {
		status: ['Уточняем состояние…', 'Не удалось получить статус подключения.', 8000],
		subscription: ['Получаем список серверов…', 'Не удалось получить серверы. Проверьте ссылку и повторите запрос.', 15000],
		remove_subscription: ['Удаляем подписку…', 'Не удалось подтвердить удаление подписки.', 10000],
		save_reserve: ['Сохраняем сервер…', 'Не удалось подтвердить сохранение сервера.', 10000],
		remove_reserve: ['Удаляем сервер…', 'Не удалось подтвердить удаление сервера.', 10000],
		save_reserve_routing: ['Проверяем и сохраняем правила Happ…', 'Не удалось подтвердить изменение правил Happ.', 45000],
		save_failover: ['Сохраняем авторезерв…', 'Не удалось подтвердить сохранение авторезерва.', 10000],
		connect: ['Сохраняем и применяем настройки…', 'Подключение не подтверждено.', 60000],
		disconnect: ['Отключаем…', 'Отключение не подтверждено.', 25000],
		probe: ['Отправляем HTTP HEAD…', 'Не удалось выполнить проверку сервера.', 20000],
	};
	async function requestConnection(action, values = {}, quiet = false) {
		const probing = action === 'probe';
		const reserveRoutingMutation = action === 'save_reserve_routing';
		const reserveMutation = action === 'save_reserve' || action === 'remove_reserve' || reserveRoutingMutation;
		const failoverMutation = action === 'save_failover';
		if (active || (scan && !probing))
			return false;
		const [busy, failed, deadline] = actions[action];
		const target = reserveRoutingMutation ? reserveRoutingStatus : reserveMutation ? reserveStatus : failoverMutation ? failover.status
			: action === 'subscription' ? listStatus : status;
		const mutation = reserveMutation || failoverMutation || action === 'connect' || action === 'disconnect' || action === 'remove_subscription';
		window.clearTimeout(failoverTimer);
		if (action === 'status' || mutation)
			window.clearTimeout(refreshTimer);
		const controller = new AbortController();
		const timeout = window.setTimeout(() => controller.abort(), deadline);
		let reconcile = false;
		let reportedFailure = false;
		let checked = false;
		let skipped = false;
		let retryHost;
		let failure = failed;
		active = action;
		if (!quiet && (action === 'status' || mutation)) {
			notice.hidden = true;
			notice.textContent = '';
		}
		updateActions();
		if (probing) {
			updateProbe(values.server, 'busy', 'Проверяем…');
			probeProgress.hidden = false;
			if (!scan)
				setStatus(probeProgress, 'busy', busy);
		} else if (!quiet) {
			setStatus(target, 'busy', action === 'connect' && values.activeServer ? 'Переключаем сервер…' : busy);
		}
		try {
			if (!L.env.token) {
				failure = 'Сессия LuCI недоступна. Откройте страницу заново.';
				throw new Error('no session');
			}
			const params = new URLSearchParams(Object.assign({ token: L.env.token }, values));
			let reply = await post(action, params, controller.signal);
			let data = await reply.json().catch(() => null);
			for (let retry = 0; probing && data?.error === 'operation_pending' && !scan?.cancelled && retry < 3; retry++) {
				await new Promise(resolve => window.setTimeout(resolve, 1000));
				if (scan?.cancelled)
					break;
				reply = await post(action, params, controller.signal);
				data = await reply.json().catch(() => null);
			}
			if (reply.status === 401 || reply.status === 403) {
				reportedFailure = true;
				failure = 'Перезайдите в LuCI и проверьте права доступа.';
				if (reply.status === 403 && action === 'subscription' && data?.ok === false && data.error === 'hwid_limit_reached')
					failure = failures.get(data.error);
				throw new Error('denied');
			}
			if (!reply.ok || data?.ok !== true) {
				reportedFailure = data?.ok === false && typeof data.error === 'string';
				if (!quiet && action === 'status' && data?.error === 'operation_pending')
					refreshWhileRestoring();
				if (probing && data?.error === 'stale_snapshot')
					refreshPending = true;
				if (probing && data?.error === 'invalid_server') {
					updateProbe(values.server, 'error', 'Недоступен', failures.get(data.error));
					checked = true;
				} else if (probing && data?.error === 'probe_failed' && scan) {
					updateProbe(values.server, 'idle', 'Не проверен', failed);
					skipped = true;
				} else if (action === 'subscription' && data?.error === 'source_not_allowed' && values.url && !values.confirmHost) {
					const host = new URL(values.url).hostname;
					if (window.confirm('Разрешить загрузку подписки с домена «' + host + '»?'))
						retryHost = host;
					else
						setStatus(listStatus, 'idle', 'Загрузка подписки отменена.');
				} else {
					failure = failures.get(data?.error) || failure;
					if (action === 'connect' && data?.error === 'check_failed' && rows.has(values.server))
						updateProbe(values.server, 'error', 'Недоступен', failure);
					throw new Error('request failed');
				}
			} else if (action === 'subscription') {
				setServers(data, selected, data.preferredServerId);
				hasSubscription = true;
				loadedSubscription = true;
				draftUrl = values.url || '';
				resetLinkEditor();
			} else if (probing) {
				setProbe(values.server, data);
				checked = true;
			} else {
				if ((action === 'connect' && (data.state !== 'connected' || data.serverId !== values.server)) ||
				    (action === 'disconnect' && data.state !== 'disconnected') ||
				    (action === 'remove_subscription' && (data.hasSubscription !== false || data.subscription)) ||
				    (action === 'save_reserve' && !data.reserve) ||
				    (action === 'remove_reserve' && data.reserve) ||
				    (reserveRoutingMutation && (data.reserve?.snapshot !== values.snapshot ||
				     (data.reserve?.hasRouting === true) !== Boolean(values.routingLink))) ||
				    (failoverMutation && data.failover?.enabled !== (values.enabled === '1')))
					throw new Error(failed);
				setConnection(data, action === 'save_reserve', failoverMutation);
				if (reserveRoutingMutation) {
					reserveRouting.input.value = '';
					setStatus(reserveRoutingStatus, 'ready', values.routingLink
						? 'Правила применятся при подключении к этому серверу.' : 'Правила Happ удалены.');
				} else if (reserveMutation) {
					setStatus(reserveStatus, 'ready', action === 'save_reserve' ? 'Сервер сохранён.' : 'Сервер удалён.');
				}
				if (failoverMutation)
					setStatus(failover.status, 'ready', data.failover.enabled ? 'Авторезерв сохранён.' : 'Авторезерв выключен.');
				if (action === 'connect' && rows.has(values.server)) {
					updateProbe(values.server, 'ready', 'Доступен', 'Контрольный HTTP HEAD при подключении');
					if (data.activeSource !== 'reserve')
						draftUrl = '';
				}
				if (action === 'remove_subscription') {
					finishRemoval();
				} else if (action === 'status' && data.hasSubscription === false && loadedSubscription) {
					clearSubscription();
				}
				if (!quiet && data.state === 'restoring')
					refreshWhileRestoring();
				if (action === 'status' && data.state !== 'disconnected' && data.hasSavedSubscription && (draftUrl || editingLink)) {
					draftUrl = '';
					resetLinkEditor();
					hideLink();
				}
				if (action === 'status' && data.subscription && !draftUrl) {
					const info = data.subscription;
					card.update(info);
					if (info.snapshot && (info.snapshot !== subscriptionServers?.snapshot ||
					    info.routingSource !== subscriptionServers?.routingSource ||
					    info.hasManualRouting !== subscriptionServers?.hasManualRouting)) {
						try {
							hideLink();
							setServers(info, selected, data.serverId);
							loadedSubscription = true;
						} catch {
							setStatus(listStatus, 'error', 'Получите список серверов заново.');
						}
					}
				}
			}
		} catch (error) {
			const message = error.name === 'AbortError' ? 'LuCI не ответил вовремя.' : failure;
			if (probing) {
				updateProbe(values.server, 'idle', 'Не проверен', message);
				setStatus(probeProgress, 'error', scan ? scan.progress + ' ' + message : message);
			} else if (target === status && !quiet) {
				confirmed = false;
				updateConnection();
				notice.hidden = false;
				notice.textContent = message;
				reconcile = mutation;
			} else if (!quiet) {
				setStatus(target, 'error', message);
				reconcile = reserveMutation || failoverMutation;
			}
		} finally {
			window.clearTimeout(timeout);
			active = '';
			updateActions();
			scheduleFailoverStatus();
		}
		if (retryHost)
			return requestConnection('subscription', { url: values.url, confirmHost: retryHost });
		if (!scan && (reconcile || refreshPending)) {
			refreshPending = false;
			const message = notice.textContent;
			await requestConnection('status');
			if (reconcile && confirmed && !reserveMutation && !failoverMutation) {
				if (action === 'remove_subscription' && connection.hasSubscription === false && !connection.subscription) {
					finishRemoval();
				} else if (action === 'connect' && !reportedFailure &&
				           connection.state === 'connected' && connection.serverId === values.server) {
					if (rows.has(values.server))
						updateProbe(values.server, 'ready', 'Доступен', 'Контрольный HTTP HEAD при подключении');
				} else {
					notice.hidden = false;
					notice.textContent = message;
				}
			}
		}
		if (checked && !scan)
			setStatus(probeProgress, 'idle', 'Проверка HEAD завершена.');
		return checked ? 'checked' : skipped ? 'skipped' : false;
	}

	async function checkServers() {
		if (scan) {
			scan.cancelled = true;
			setStatus(probeProgress, 'busy', 'Остановим проверку после текущего сервера.');
			updateActions();
			return;
		}
		if (active || !rows.size)
			return;
		const ids = [...rows.keys()];
		scan = { cancelled: false, progress: '' };
		let count = 0;
		let skipped = 0;
		const progress = () => 'Проверено ' + count + ' из ' + ids.length + '.' +
			(skipped ? ' Без результата: ' + skipped + '.' : '');
		probeProgress.hidden = false;
		for (const id of ids)
			updateProbe(id, 'idle', 'Не проверен');
		try {
			for (const id of ids) {
				if (scan.cancelled || !node.isConnected)
					break;
				scan.progress = progress();
				setStatus(probeProgress, 'busy', scan.progress);
				const result = await requestConnection('probe', { snapshot: rows.get(id).snapshot, server: id });
				if (!result)
					break;
				if (result === 'checked')
					count++;
				else
					skipped++;
			}
			if (scan.cancelled)
				setStatus(probeProgress, 'idle', 'Проверка остановлена. ' + progress());
			else if (count + skipped === ids.length)
				setStatus(probeProgress, 'idle', progress());
		} finally {
			scan = null;
			updateActions();
		}
		if (refreshPending && node.isConnected) {
			refreshPending = false;
			requestConnection('status');
		}
	}

	form.addEventListener('submit', event => {
		event.preventDefault();
		if (getServers.disabled)
			return;
		hideLink();
		if (url.node.hidden && !draftUrl) {
			requestConnection('subscription', { saved: '1' });
			return;
		}
		const value = url.node.hidden ? draftUrl : subscriptionUrl(url.input.value.trim());
		if (!value) {
			listStatus.textContent = 'Вставьте полную ссылку HTTPS без пробелов.';
			url.input.setAttribute('aria-invalid', 'true');
			url.input.setAttribute('aria-describedby', url.description.id + ' ' + listStatus.id);
			url.input.focus();
			return;
		}
		clearUrlError();
		setInputVisibility(false);
		requestConnection('subscription', { url: value });
	});
	removeSubscription.addEventListener('click', () => {
		if (canRemoveSubscription() &&
		    window.confirm('Удалить ссылку подписки и список серверов с роутера?'))
			requestConnection('remove_subscription');
	});
	reserveForm.addEventListener('submit', event => {
		event.preventDefault();
		const name = reserveName.input.value.trim();
		const link = reserveLink.input.value.trim();
		reserveName.input.value = '';
		reserveLink.input.value = '';
		if (saveReserve.disabled)
			return;
		if (!validServerName(name) || new TextEncoder().encode(name).length > 160) {
			setStatus(reserveStatus, 'error', failures.get('invalid_reserve_name'));
			reserveName.input.focus();
		} else if (link.length > 8192 || !link.startsWith('vless://') || /[\r\n]/.test(link)) {
			setStatus(reserveStatus, 'error', 'Вставьте одну полную ссылку VLESS.');
			reserveLink.input.focus();
		} else {
			requestConnection('save_reserve', { name, link, ...(reserve ? { snapshot: reserve.snapshot } : {}) });
		}
	});
	removeReserve.addEventListener('click', () => {
		if (reserve && !removeReserve.disabled && window.confirm('Удалить сервер по ссылке и его правила Happ?'))
			requestConnection('remove_reserve', { snapshot: reserve.snapshot });
	});
	reserveRoutingForm.addEventListener('submit', event => {
		event.preventDefault();
		if (!reserve || saveReserveRouting.disabled)
			return;
		const link = reserveRouting.input.value.trim();
		const prefix = link.match(/^happ:\/\/routing\/(?:add|onadd)\//)?.[0] || '';
		const payload = link.slice(prefix.length);
		if (link.length > HAPP_LINK_LIMIT || !/^[A-Za-z0-9+/_-]+=*$/.test(payload)) {
			setStatus(reserveRoutingStatus, 'error', 'Вставьте одну ссылку Happ или Base64 профиля.');
			reserveRouting.input.focus();
			return;
		}
		// Base64url keeps long profiles within LuCI's form limit after URL encoding.
		const routingLink = prefix + payload.replace(/\+/g, '-').replace(/\//g, '_');
		requestConnection('save_reserve_routing', { snapshot: reserve.snapshot, routingLink });
	});
	removeReserveRouting.addEventListener('click', () => {
		if (reserve && !removeReserveRouting.disabled)
			requestConnection('save_reserve_routing', { snapshot: reserve.snapshot });
	});
	connect.addEventListener('click', () => {
		if (!confirmed)
			return;
		const snapshot = rows.get(selected)?.snapshot;
		const routing = !routeChoice.hidden && !routeSource.disabled && routeSource.value ? { routingSource: routeSource.value } : {};
		if (switching())
			requestConnection('connect', { snapshot, server: selected, activeServer: connection.serverId, ...routing });
		else if (connection.state !== 'disconnected')
			requestConnection('disconnect');
		else if (rows.has(selected))
			requestConnection('connect', { snapshot, server: selected, ...routing });
	});
	routeSource.addEventListener('change', updateActions);
	check.addEventListener('click', () => {
		if (rows.has(selected))
			requestConnection('probe', { snapshot: rows.get(selected).snapshot, server: selected });
	});
	checkAll.addEventListener('click', checkServers);
	refresh.addEventListener('click', () => requestConnection('status'));
	requestConnection('status');

	return {
		node,
		hideLink() {
			hideLink();
			setInputVisibility(false);
		},
		refresh() {
			if (active || scan)
				refreshPending = true;
			else
				requestConnection('status');
		},
	};
}

function validDevice(value) {
	return typeof value === 'string' && /^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$/.test(value) && value !== 'lo';
}

function validIPv4(value) {
	return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(value) &&
		value.split('.').every(octet => Number(octet) <= 255);
}

function labelText(value) {
	return typeof value === 'string'
		? value.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, 96) : '';
}

function readRoutingStatus(profile, status) {
	if (!['applied', 'default', 'inactive', 'unverified'].includes(status?.state))
		return null;
	if (status.state !== 'applied')
		return { state: status.state };

	const { counts, rules, domainStrategy } = status;
	const unverified = { state: 'unverified' };
	if (!profile || !['AsIs', 'IPIfNonMatch'].includes(domainStrategy) ||
	    !Array.isArray(rules) || rules.length === 0 || rules.length > GROUPS.length * 2 || !counts)
		return unverified;

	const actual = { block: 0, proxy: 0, direct: 0 };
	let position = -1;
	for (const rule of rules) {
		const group = GROUPS.findIndex(({ tag }) => tag === rule?.tag);
		if (group < 0 || !['domain', 'ip'].includes(rule.kind) || !Array.isArray(rule.values) ||
		    rule.values.length === 0 || rule.values.length > 512)
			return unverified;
		const pattern = rule.kind === 'domain' ? /^(?:domain|full|regexp|geosite):.+$/ :
			/^(?:geoip:[a-z0-9_-]+|[0-9a-fA-F.:]+(?:\/[0-9]+)?)$/;
		if (!rule.values.every(value => typeof value === 'string' && value.length <= 512 &&
		    !/[^!-~]/.test(value) && !value.includes('://') && pattern.test(value)))
			return unverified;

		const next = group * 2 + (rule.kind === 'ip' ? 1 : 0);
		if (next <= position)
			return unverified;
		position = next;
		actual[rule.tag] += rule.values.length;
	}
	return GROUPS.every(({ tag }) => counts[tag] === actual[tag]) ? status : unverified;
}

function validSubscriptionUserAgent(value) {
	return typeof value === 'string' && value.length > 0 && value.length <= USER_AGENT_LIMIT &&
		value.trim() === value && !/[^ -~]/.test(value);
}

function readSettings(data) {
	if (typeof data.editable !== 'boolean' || !Array.isArray(data.networks) || data.networks.length > 128 ||
	    (data.visionUdp443 !== undefined && typeof data.visionUdp443 !== 'boolean') ||
	    (data.subscriptionUserAgent !== undefined && !validSubscriptionUserAgent(data.subscriptionUserAgent)) ||
	    (data.routing != null && (!['happ', 'incy'].includes(data.routing.source) ||
	     (data.routing.managedGeo !== undefined && data.routing.managedGeo !== true) ||
	     (data.routing.fromSubscription !== undefined && data.routing.fromSubscription !== true) ||
	     (data.routing.fromReserve !== undefined && (data.routing.fromReserve !== true ||
	      data.routing.source !== 'happ' || data.routing.fromSubscription === true)) ||
	     (data.routing.legacy !== undefined && data.routing.legacy !== true))))
		throw new Error('invalid settings');
	data.routingStatus = readRoutingStatus(data.routing, data.routingStatus);
	if (data.capture != null) {
		const { interface: device, mode = 'selected', sources } = data.capture;
		if (!validDevice(device) || !['all', 'selected'].includes(mode) ||
		    (mode === 'all' ? sources !== undefined : !Array.isArray(sources) ||
		     !sources.length || sources.length > SOURCE_LIMIT || !sources.every(validIPv4)))
			throw new Error('invalid capture settings');
		data.capture = { ...data.capture, mode };
	}
	const devices = new Set();
	for (const network of data.networks) {
		if (!network || !validDevice(network.device) || devices.has(network.device) || !Array.isArray(network.clients) ||
		    network.clients.length > 256 || !network.clients.every(client => client && validIPv4(client.address)))
			throw new Error('invalid networks');
		devices.add(network.device);
	}
	return data;
}

function capturePanel(saveCapture, refreshSettings) {
	const modeHint = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'mode-help' });
	const mode = E('select', {
		id: PREFIX + 'mode', class: 'vpn-routing-field vpn-routing-server-select', 'aria-describedby': modeHint.id,
	}, [
		text('option', '', 'Вся локальная сеть', { value: 'all' }),
		text('option', '', 'Только выбранные устройства', { value: 'selected' }),
	]);
	const network = E('select', { id: PREFIX + 'network', class: 'vpn-routing-field vpn-routing-server-select', required: '' });
	const client = E('select', { id: PREFIX + 'client', class: 'vpn-routing-field vpn-routing-server-select' });
	const add = text('button', 'vpn-routing-button', 'Добавить', { type: 'button' });
	const refresh = text('button', 'vpn-routing-button', 'Обновить список', { type: 'button' });
	const save = text('button', 'vpn-routing-button vpn-routing-primary', 'Сохранить режим', { type: 'submit' });
	const sources = field('sources', 'IPv4-адреса устройств', {
		rows: 2, placeholder: '192.168.1.50',
		help: 'Добавьте устройства из списка или введите их IPv4-адреса через пробел или с новой строки.',
	});
	sources.input.maxLength = 512;
	const feedback = text('p', 'vpn-routing-status', '', {
		id: PREFIX + 'capture-status', role: 'status', 'aria-atomic': 'true', hidden: '',
	});
	network.setAttribute('aria-errormessage', feedback.id);
	sources.input.setAttribute('aria-errormessage', feedback.id);
	const fields = E('div', { class: 'vpn-routing-device-fields' }, [
		E('div', { class: 'vpn-routing-form-field' }, [text('label', 'vpn-routing-label', 'Режим', { for: mode.id }), mode]),
		E('div', { class: 'vpn-routing-form-field' }, [text('label', 'vpn-routing-label', 'Интерфейс LAN', { for: network.id }), network]),
	]);
	const deviceFields = E('div', { class: 'vpn-routing-device-fields', hidden: '' }, [
		E('div', { class: 'vpn-routing-form-field' }, [
			text('label', 'vpn-routing-label', 'Устройство из списка DHCP', { for: client.id }),
			E('div', { class: 'vpn-routing-device-picker' }, [client, add]),
		]), sources.node,
	]);
	const node = E('form', { class: 'vpn-routing-pane vpn-routing-devices', novalidate: '', 'aria-labelledby': PREFIX + 'device-title' }, [
		E('div', { class: 'vpn-routing-section-heading' }, [text('h2', '', 'Проксирование', { id: PREFIX + 'device-title' }), refresh]),
		fields, modeHint, deviceFields, E('div', { class: 'vpn-routing-actions' }, [save]), feedback,
	]);
	let networks = [];
	let changed = false;
	let editable = false;
	const selected = () => networks.find(item => item.device === network.value);
	const addresses = () => sources.input.value.trim().split(/\s+/).filter(Boolean);

	function syncControls() {
		const selectedMode = mode.value === 'selected';
		const writable = editable && networks.length > 0;
		deviceFields.hidden = !selectedMode;
		modeHint.textContent = selectedMode
			? 'Правила VPN Routing действуют для указанных IPv4-адресов.'
			: 'Правила VPN Routing действуют для всех устройств этой сети, включая новые. Локальный доступ сохраняется.';
		mode.disabled = network.disabled = save.disabled = !writable;
		sources.input.required = selectedMode;
		sources.input.disabled = !writable || !selectedMode;
		client.disabled = !writable || !selectedMode || !selected()?.clients.length;
		add.disabled = client.disabled || !client.value;
	}

	function syncClients() {
		const list = selected()?.clients || [];
		client.replaceChildren(text('option', '', list.length ? 'Выберите устройство' : 'Устройства DHCP не найдены', { value: '' }),
			...list.map(item => {
				const name = labelText(item.name);
				return text('option', '', name ? name + ' · ' + item.address : item.address, { value: item.address });
			}));
		syncControls();
	}

	function edited() {
		changed = true;
		network.removeAttribute('aria-invalid');
		sources.input.removeAttribute('aria-invalid');
		if (feedback.hidden || feedback.dataset.state !== 'idle') {
			feedback.hidden = false;
			setStatus(feedback, 'idle', 'Есть несохранённые изменения.');
		}
	}

	mode.addEventListener('change', () => {
		edited();
		syncControls();
	});
	network.addEventListener('change', () => {
		edited();
		syncClients();
	});
	client.addEventListener('change', () => { add.disabled = client.disabled || !client.value; });
	sources.input.addEventListener('input', edited);
	add.addEventListener('click', () => {
		if (client.disabled || !client.value)
			return;
		const next = new Set(addresses());
		if (next.has(client.value))
			return;
		next.add(client.value);
		if (next.size > SOURCE_LIMIT) {
			feedback.hidden = false;
			setStatus(feedback, 'error', 'Можно указать до ' + SOURCE_LIMIT + ' адресов.');
			return;
		}
		sources.input.value = Array.from(next).join('\n');
		edited();
	});
	refresh.addEventListener('click', refreshSettings);
	node.addEventListener('submit', event => {
		event.preventDefault();
		if (!editable)
			return;
		if (!selected()) {
			feedback.hidden = false;
			setStatus(feedback, 'error', 'Выберите доступный интерфейс LAN.');
			network.setAttribute('aria-invalid', 'true');
			network.focus();
			return;
		}
		const payload = { interface: network.value, mode: mode.value };
		if (mode.value === 'selected') {
			const values = Array.from(new Set(addresses()));
			if (!values.length || values.length > SOURCE_LIMIT || !values.every(validIPv4)) {
				feedback.hidden = false;
				setStatus(feedback, 'error', 'Укажите от 1 до ' + SOURCE_LIMIT + ' IPv4-адресов устройств.');
				sources.input.setAttribute('aria-invalid', 'true');
				sources.input.focus();
				return;
			}
			payload.sources = values.join(' ');
		}
		saveCapture(payload);
	});

	return {
		node, feedback,
		update(data, reset) {
			networks = data.networks;
			const useSaved = reset || !changed;
			const current = useSaved ? data.capture?.interface || 'br-lan' : network.value;
			network.replaceChildren(text('option', '', 'Выберите интерфейс', { value: '' }),
				...networks.map(item => {
					const label = labelText(item.label);
					return text('option', '', label && label !== item.device ? label + ' · ' + item.device : item.device,
						{ value: item.device });
				}));
			if (current && !networks.some(item => item.device === current))
				network.appendChild(text('option', '', current + ' · недоступен', { value: current, disabled: '' }));
			network.value = current;
			if (useSaved) {
				mode.value = data.capture?.mode || 'all';
				sources.input.value = (data.capture?.sources || []).join('\n');
				changed = false;
			}
			syncClients();
		},
		setControls(writable, busy) {
			editable = writable;
			syncControls();
			refresh.disabled = busy;
		},
	};
}

function hwidPanel() {
	const help = 'VPN Routing передаёт этот идентификатор при получении подписки.';
	const hwid = field('hwid', 'HWID', { placeholder: '—', help });
	hwid.input.readOnly = true;
	hwid.description.setAttribute('role', 'status');
	hwid.description.setAttribute('aria-atomic', 'true');
	const copy = text('button', 'vpn-routing-button', 'Копировать', {
		type: 'button', 'aria-label': 'Копировать HWID', disabled: '',
	});
	copy.addEventListener('click', () => copyField(hwid.input, copy, hwid.description, 'HWID'));
	return {
		node: E('section', { class: 'vpn-routing-pane vpn-routing-devices', 'aria-labelledby': PREFIX + 'hwid-title' }, [
			text('h2', '', 'Идентификатор роутера', { id: PREFIX + 'hwid-title' }),
			hwid.node, E('div', { class: 'vpn-routing-actions' }, [copy]),
		]),
		update(value, busy) {
			const id = typeof value === 'string' && /^[0-9a-f]{32}$/.test(value) ? value : '';
			if (id && hwid.input.value === id)
				return;
			hwid.input.value = id;
			copy.disabled = !id;
			hwid.description.textContent = id ? help
				: busy ? 'Загружаем HWID…' : 'HWID недоступен. Обновите настройки.';
		},
	};
}

function routingCondition(value) {
	const match = /^(domain|full|regexp|geosite|geoip):(.+)$/.exec(value);
	const title = match ? RULE_KINDS[match[1]] : value.includes('/') ? 'Подсеть' : 'IP-адрес';
	return E('li', { class: 'vpn-routing-route-condition' }, [
		text('span', 'vpn-routing-route-kind', title),
		text('code', '', match ? match[2] : value),
	]);
}

function routingRuleGroups(rules, counts, expanded) {
	return GROUPS.filter(({ tag }) => counts[tag] > 0).map(({ tag, title }) => {
		const conditions = rules.filter(rule => rule.tag === tag)
			.flatMap(rule => rule.values.map(routingCondition));
		const group = E('details', { class: 'vpn-routing-advanced vpn-routing-route-group', 'data-route': tag }, [
			E('summary', {}, [
				text('span', 'vpn-routing-route-title', title),
				text('span', 'vpn-routing-route-count', ' · ' + counts[tag]),
			]),
			E('div', { class: 'vpn-routing-route-list', tabindex: '0', role: 'region', 'aria-label': 'Условия: ' + title }, [
				E('ul', {}, conditions),
			]),
		]);
		group.open = expanded.has(tag);
		return group;
	});
}

function routingOverview(refreshSettings) {
	const heading = text('h2', '', 'Маршрутизация', { id: PREFIX + 'route-title' });
	const refresh = text('button', 'vpn-routing-button', 'Обновить статус', { type: 'button' });
	const status = text('p', 'vpn-routing-status', 'Загружаем статус маршрутизации…', {
		role: 'status', 'aria-atomic': 'true', 'data-state': 'busy',
	});
	const hint = text('p', 'vpn-routing-hint', '', { hidden: '' });
	const order = text('p', 'vpn-routing-hint', '');
	const groups = E('div', { class: 'vpn-routing-route-groups' });
	const geodata = text('p', 'vpn-routing-hint', 'Загружены базы доменов и IP (GeoSite и GeoIP).', { hidden: '' });
	const rules = E('div', { class: 'vpn-routing-rules', id: PREFIX + 'current-rules', hidden: '' }, [
		text('h3', '', 'Действующие правила'), order, groups,
		text('p', 'vpn-routing-hint', 'Остальной перехваченный трафик — через VPN.'), geodata,
	]);
	let displayedRules;
	refresh.addEventListener('click', refreshSettings);
	return {
		node: E('section', { class: 'vpn-routing-pane vpn-routing-devices', 'aria-labelledby': heading.id }, [
			E('div', { class: 'vpn-routing-section-heading' }, [heading, refresh]),
			status, hint, rules,
		]),
		update(settings, busy) {
			const profile = settings?.routing;
			const runtime = settings?.routingStatus;
			const applied = runtime?.state === 'applied';
			const format = profile?.source === 'happ' ? 'Happ' : 'INCY';
			let label = busy ? 'Загружаем статус маршрутизации…' : 'Статус маршрутизации недоступен';
			let detail = busy ? '' : 'Обновите статус.', kind = busy ? 'busy' : 'empty';
			if (applied) {
				label = profile.fromReserve ? 'Правила Happ для сервера по ссылке применены' : profile.fromSubscription
					? 'Правила подписки (' + format + ') применены'
					: 'Локальные правила (' + format + ') применены';
				detail = profile.legacy ? 'Профиль сохранён в прежней версии VPN Routing.' : '';
				kind = 'ready';
			} else if (runtime?.state === 'default') {
				label = 'Весь перехваченный внешний трафик идёт через VPN';
				detail = 'Роутер и локальные адреса доступны напрямую.';
				kind = 'ready';
			} else if (runtime?.state === 'inactive') {
				label = 'VPN отключён';
				detail = profile ? 'Профиль ' + format + ' сохранён. Действующие правила появятся после подключения.'
					: 'Действующие правила появятся после подключения.';
			} else if (runtime?.state === 'unverified') {
				label = 'Применение правил пока не подтверждено';
				detail = 'Проверьте подключение и обновите статус.';
				kind = 'warning';
			}
			if (label !== status.textContent || kind !== status.dataset.state)
				setStatus(status, kind, label);
			hint.hidden = !detail;
			hint.textContent = detail;

			const current = applied ? runtime.rules : undefined;
			if (current !== displayedRules) {
				const expanded = new Set(Array.from(groups.querySelectorAll('details[open]'), group => group.dataset.route));
				groups.replaceChildren(...(applied ? routingRuleGroups(current, runtime.counts, expanded) : []));
				displayedRules = current;
			}
			rules.hidden = !applied;
			geodata.hidden = !applied || profile.managedGeo !== true;
			order.textContent = 'Срабатывает первое совпадение при проверке сверху вниз.' +
				(runtime?.domainStrategy === 'IPIfNonMatch'
					? ' Если домен не совпал ни с одним условием, возможна повторная проверка по IP.' : '');
			refresh.disabled = busy;
		},
	};
}

function readDnsSettings(data) {
	if (!['system', ...DNS_PROFILES.map(({ id }) => id)].includes(data.profile) ||
	    typeof data.encryptedAvailable !== 'boolean' ||
	    (data.configurable !== undefined && typeof data.configurable !== 'boolean') ||
	    !Array.isArray(data.addresses) || data.addresses.length > 16 ||
	    !data.addresses.every(value => typeof value === 'string' && value.length <= 512 && !/[\x00-\x20\x7f]/.test(value)) ||
	    (data.address !== undefined && (typeof data.address !== 'string' || data.address.length > 512)) ||
	    (data.bootstrap !== undefined && !validIPv4(data.bootstrap)))
		throw new Error('invalid DNS settings');
	return data;
}

function dnsPanel(request) {
	const heading = text('h2', '', 'Локальный DNS', { id: PREFIX + 'dns-title' });
	const current = text('p', 'vpn-routing-status', 'Загружаем текущий DNS…', {
		role: 'status', 'aria-atomic': 'true', 'data-state': 'busy',
	});
	const servers = E('ul', { class: 'vpn-routing-dns-addresses', 'aria-label': 'Действующие DNS-серверы', hidden: '' });
	const help = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'dns-help', hidden: '' });
	const selection = E('select', {
		id: PREFIX + 'dns-profile', class: 'vpn-routing-field vpn-routing-server-select', 'aria-describedby': help.id,
	}, [
		text('option', '', 'Выберите DNS-сервер', { value: '' }),
		...DNS_PROFILES.map(({ id, label }) => text('option', '', label, { value: id })),
	]);
	const address = field('dns-address', 'Адрес сервера', {
		placeholder: '77.88.8.8 или https://…/dns-query',
		help: 'Поддерживаются IPv4, IPv4#порт и адреса с префиксом https://, tls:// или quic://.',
	});
	address.input.maxLength = 512;
	const bootstrap = field('dns-bootstrap', 'IPv4 для первого запроса', {
		placeholder: '1.1.1.1', help: 'Необязательно. Нужен для разрешения имени зашифрованного сервера.',
	});
	bootstrap.input.maxLength = 15;
	bootstrap.input.inputMode = 'decimal';
	const apply = text('button', 'vpn-routing-button vpn-routing-primary', 'Сохранить и применить DNS', { type: 'submit' });
	const check = text('button', 'vpn-routing-button', 'Проверить текущий DNS', { type: 'button' });
	const reload = text('button', 'vpn-routing-button', 'Обновить DNS', { type: 'button', hidden: '' });
	const feedback = text('p', 'vpn-routing-status', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const node = E('form', { class: 'vpn-routing-pane vpn-routing-devices', 'aria-labelledby': heading.id }, [
		heading, current, servers,
		text('p', 'vpn-routing-hint', 'Роутер использует этот сервер для запросов от устройств, которые получают DNS от OpenWrt.'),
		E('div', { class: 'vpn-routing-form-field' }, [text('label', 'vpn-routing-label', 'DNS-сервер', { for: selection.id }), selection]),
		help, address.node, bootstrap.node, E('div', { class: 'vpn-routing-actions' }, [apply, check, reload]), feedback,
	]);
	let value = null, busy = true, changed = false;
	const custom = () => selection.value === 'custom';
	const encrypted = () => /^(?:https|tls|quic):\/\//.test(address.input.value.trim());
	function sync() {
		const editable = !busy && value && value.configurable !== false;
		const profile = DNS_PROFILES.find(({ id }) => id === selection.value);
		const hasProxy = value?.encryptedAvailable === true;
		selection.disabled = !editable;
		for (const option of selection.options)
			option.disabled = !hasProxy && DNS_PROFILES.some(({ id, encrypted }) => id === option.value && encrypted);
		address.node.hidden = !custom();
		address.input.disabled = !editable || !custom();
		address.input.required = custom();
		bootstrap.node.hidden = !custom() || !encrypted();
		bootstrap.input.disabled = !editable || bootstrap.node.hidden;
		apply.disabled = !editable || !profile || ((profile.encrypted || (custom() && encrypted())) && !hasProxy);
		check.disabled = busy || !value;
		reload.hidden = !!value && value.configurable !== false;
		reload.disabled = busy;
		const message = value?.reason === 'dns_unavailable' ? 'Проверьте службу dnsmasq и обновите данные.'
			: value?.configurable === false ? 'Эту конфигурацию можно изменить в настройках OpenWrt.'
			: value && !hasProxy ? 'Для DoH, DoT и DoQ установите пакет dnsproxy из репозитория OpenWrt.' : '';
		help.hidden = !message;
		help.textContent = message;
	}
	function edited() {
		changed = true;
		feedback.hidden = true;
		sync();
	}
	selection.addEventListener('change', edited);
	address.input.addEventListener('input', edited);
	bootstrap.input.addEventListener('input', edited);
	check.addEventListener('click', () => request('check_dns'));
	reload.addEventListener('click', () => request('dns_settings'));
	node.addEventListener('submit', event => {
		event.preventDefault();
		if (apply.disabled)
			return;
		const values = { profile: selection.value };
		if (custom()) {
			values.address = address.input.value.trim();
			if (!bootstrap.node.hidden && bootstrap.input.value.trim())
				values.bootstrap = bootstrap.input.value.trim();
		}
		request('apply_dns', values);
	});
	sync();
	return {
		node, feedback,
		setBusy(active) {
			busy = active;
			sync();
		},
		update(data, applied = false) {
			value = data;
			if (applied)
				changed = false;
			const profile = DNS_PROFILES.find(({ id }) => id === data?.profile);
			if (!changed) {
				selection.value = profile?.id || '';
				address.input.value = data?.address || '';
				bootstrap.input.value = data?.bootstrap || '';
			}
			const known = data && (profile || data.addresses.length || data.configurable !== false);
			setStatus(current, known ? 'empty' : 'warning', profile ? 'Сейчас используется ' + profile.label
				: known ? 'DNS из настроек OpenWrt' : 'Текущий DNS не удалось определить');
			servers.replaceChildren(...(data?.addresses || []).map(item => text('li', '', item)));
			servers.hidden = !data?.addresses.length;
			sync();
		},
	};
}

function quicPanel(save) {
	const heading = text('h2', '', 'QUIC через VPN', { id: PREFIX + 'quic-title' });
	const help = text('p', 'vpn-routing-hint',
		'Для IPv4-трафика через VLESS Vision. В выключенном положении действуют параметры профиля. Применение может кратко переподключить VPN.',
		{ id: PREFIX + 'quic-help' });
	const enabled = E('input', { id: PREFIX + 'quic-enabled', type: 'checkbox', 'aria-describedby': help.id });
	const apply = text('button', 'vpn-routing-button vpn-routing-primary', 'Сохранить и применить', { type: 'submit' });
	const feedback = text('p', 'vpn-routing-status', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const node = E('form', { class: 'vpn-routing-pane vpn-routing-devices', 'aria-labelledby': heading.id }, [
		heading,
		E('label', { class: 'vpn-routing-toggle-option' }, [enabled, text('span', '', 'Разрешить UDP/443')]),
		help, E('div', { class: 'vpn-routing-actions' }, [apply]), feedback,
	]);
	let saved = null;
	let busy = false;
	function sync() {
		enabled.disabled = busy || saved === null;
		apply.disabled = enabled.disabled || enabled.checked === saved;
	}
	enabled.addEventListener('change', () => {
		feedback.hidden = true;
		sync();
	});
	node.addEventListener('submit', event => {
		event.preventDefault();
		if (!apply.disabled)
			save({ enabled: enabled.checked ? '1' : '0' });
	});
	sync();
	return {
		node, feedback,
		update(value, working) {
			const edited = saved !== null && enabled.checked !== saved;
			saved = value;
			busy = working;
			if (!edited)
				enabled.checked = saved === true;
			sync();
		},
	};
}

function subscriptionAgentPanel(save) {
	const heading = text('h2', '', 'Подписка', { id: PREFIX + 'subscription-agent-title' });
	const help = text('p', 'vpn-routing-hint', 'Используется при ручном и автоматическом обновлении подписки.',
		{ id: PREFIX + 'subscription-agent-help' });
	const selection = E('select', {
		class: 'vpn-routing-field', id: PREFIX + 'subscription-agent', 'aria-describedby': help.id,
	}, [
		...SUBSCRIPTION_USER_AGENTS.map(({ value, label }) => text('option', '', label, { value })),
		text('option', '', 'Свой User-Agent', { value: 'custom' }),
	]);
	const custom = field('subscription-agent-custom', 'Свой User-Agent', { help: USER_AGENT_HELP });
	custom.input.maxLength = USER_AGENT_LIMIT;
	custom.input.required = true;
	const saveButton = text('button', 'vpn-routing-button vpn-routing-primary', 'Сохранить User-Agent', { type: 'submit' });
	const feedback = text('p', 'vpn-routing-status', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const node = E('form', { class: 'vpn-routing-pane vpn-routing-devices', 'aria-labelledby': heading.id }, [
		heading,
		E('div', { class: 'vpn-routing-form-field' }, [
			text('label', 'vpn-routing-label', 'User-Agent подписки', { for: selection.id }),
			selection, help,
		]),
		custom.node, E('div', { class: 'vpn-routing-actions' }, [saveButton]), feedback,
	]);
	let saved = null;
	let available = false;
	let busy = false;

	function value() {
		return selection.value === 'custom' ? custom.input.value : selection.value;
	}

	function sync() {
		const own = selection.value === 'custom';
		const agent = value();
		const valid = validSubscriptionUserAgent(agent);
		selection.disabled = !available || busy;
		custom.node.hidden = !own;
		custom.input.disabled = !own || selection.disabled;
		if (own && agent && !valid)
			custom.input.setAttribute('aria-invalid', 'true');
		else
			custom.input.removeAttribute('aria-invalid');
		saveButton.disabled = selection.disabled || !valid || agent === saved;
	}

	function edited() {
		feedback.hidden = true;
		sync();
	}
	selection.addEventListener('change', edited);
	custom.input.addEventListener('input', edited);
	node.addEventListener('submit', event => {
		event.preventDefault();
		if (!saveButton.disabled)
			save({ userAgent: value() });
	});
	sync();

	return {
		node, feedback,
		update(agent, working) {
			available = agent !== null;
			busy = working;
			if (available) {
				const draft = value();
				if (agent !== saved && (saved === null || draft === saved || draft === agent)) {
					const preset = SUBSCRIPTION_USER_AGENTS.some(({ value }) => value === agent);
					selection.value = preset ? agent : 'custom';
					if (!preset)
						custom.input.value = agent;
				}
				saved = agent;
			}
			sync();
		},
	};
}

function settingsPanel(refreshConnection) {
	const identity = hwidPanel();
	const capture = capturePanel(values => request('save_capture', values), () => request('settings'));
	const overview = routingOverview(() => request('settings'));
	const quic = quicPanel(values => request('save_quic', values));
	const subscriptionAgent = subscriptionAgentPanel(values => request('save_subscription_user_agent', values));
	const dns = dnsPanel(request);
	const errors = new Map(Object.entries({
		settings_busy: 'Отключите VPN Routing, чтобы сохранить настройки.',
		operation_pending: 'VPN Routing ещё выполняет операцию. Подождите и обновите настройки.',
		settings_unavailable: 'Не удалось получить список сетей. Обновите список.',
		invalid_user_agent: USER_AGENT_HELP,
		capture_policy: 'Проверьте интерфейс LAN и, если выбран отдельный список устройств, их IPv4-адреса.',
		policy_invalid: 'LuCI не смог прочитать сохранённые настройки VPN Routing.',
		dependency_missing: 'На роутере отсутствует один из компонентов VPN Routing.',
		storage_error: 'LuCI не смог сохранить настройки. Повторите попытку.',
		check_failed: 'Подключение не прошло проверку. Проверьте доступность сервера.',
		memory_pressure: 'На роутере мало свободной памяти. Повторите применение позже.',
		rollback_failed: 'Восстановление подключения пока не подтверждено. Проверьте статус.',
		request_too_large: 'Сократите входные данные и повторите попытку.',
		too_large: 'Сократите входные данные и повторите попытку.',
		dns_invalid: 'Проверьте адрес DNS-сервера и IPv4 для первого запроса.',
		dns_conflict: 'DNS уже управляется другой настройкой OpenWrt. Проверьте DHCP и DNS.',
		dns_unavailable: 'Локальный DNS OpenWrt недоступен. Проверьте службу dnsmasq.',
		dns_dependency: 'Для выбранного сервера требуется пакет dnsproxy.',
		dns_check_failed: 'DNS-сервер не ответил на контрольный запрос. Проверьте адрес и доступность.',
		dns_apply_failed: 'DNS не удалось применить. Предыдущая конфигурация восстановлена.',
		dns_rollback_failed: 'Не удалось подтвердить восстановление DNS. Проверьте настройки OpenWrt.',
	}));
	let settings = null;
	let busy = false;
	let refreshPending = false;
	let dnsRefreshPending = false;
	updateControls();

	function updateControls() {
		capture.setControls(settings?.editable === true && !busy, busy);
		identity.update(settings?.hwid, busy);
		overview.update(settings, busy);
		quic.update(settings ? settings.visionUdp443 === true : null, busy);
		subscriptionAgent.update(settings?.subscriptionUserAgent ?? null, busy);
		dns.setBusy(busy);
	}

	async function request(action, values = {}) {
		if (busy) {
			if (action === 'settings')
				refreshPending = true;
			if (action === 'dns_settings')
				dnsRefreshPending = true;
			return;
		}
		const reading = action === 'settings';
		const isDns = DNS_ACTIONS.has(action);
		const isQuic = action === 'save_quic';
		const isSubscriptionAgent = action === 'save_subscription_user_agent';
		const dnsMessages = {
			dns_settings: ['Загружаем DNS…', 'Не удалось получить текущий DNS. Обновите данные.'],
			check_dns: ['Проверяем текущий DNS…', 'Не удалось проверить DNS. Повторите запрос.'],
			apply_dns: ['Проверяем и применяем DNS…', 'Не удалось подтвердить применение DNS. Обновите данные.'],
		};
		const target = isDns ? dns.feedback : isQuic ? quic.feedback
			: isSubscriptionAgent ? subscriptionAgent.feedback : capture.feedback;
		const controller = new AbortController();
		const timeout = window.setTimeout(() => controller.abort(), isDns || isQuic ? 45000 : 10000);
		let failure = isDns ? dnsMessages[action][1] : isQuic ? 'Не удалось подтвердить применение QUIC.'
			: reading ? 'Не удалось загрузить настройки. Обновите список.'
			: 'Не удалось подтвердить сохранение. Обновите настройки.';
		let unknownDns = action === 'apply_dns';
		busy = true;
		target.hidden = false;
		setStatus(target, 'busy', isDns ? dnsMessages[action][0] : isQuic ? 'Применяем настройку QUIC…'
			: reading ? 'Загружаем настройки…' : 'Сохраняем настройки…');
		updateControls();
		try {
			if (!L.env.token) {
				failure = 'Сессия LuCI недоступна. Откройте страницу заново.';
				throw new Error('no session');
			}
			const body = new URLSearchParams(values);
			body.set('token', L.env.token);
			const reply = await post(action, body, controller.signal);
			if (reply.status === 401 || reply.status === 403) {
				failure = 'Перезайдите в LuCI и проверьте права доступа.';
				throw new Error('denied');
			}
			if (reply.status === 413) {
				failure = errors.get('request_too_large');
				throw new Error('too large');
			}
			const data = await reply.json();
			if (!reply.ok || data?.ok !== true) {
				failure = errors.get(data?.error) || failure;
				if (!isDns && (data?.error === 'settings_busy' || data?.error === 'operation_pending'))
					refreshPending = !reading;
				unknownDns = unknownDns && (!data?.error || data.error === 'dns_rollback_failed' || data.error === 'internal_error');
				throw new Error('settings request failed');
			}
			if (isDns) {
				const effective = readDnsSettings(data);
				if (action !== 'dns_settings' && effective.checked !== true)
					throw new Error('missing DNS response');
				dns.update(effective, action === 'apply_dns');
				target.hidden = action === 'dns_settings';
				if (action !== 'dns_settings')
					setStatus(target, 'ready', action === 'check_dns' ? 'DNS ответил на контрольный запрос.'
						: 'DNS сохранён и применён.');
				return;
			}
			const effective = readSettings(data);
			if (isQuic && effective.visionUdp443 !== (values.enabled === '1'))
				throw new Error('unconfirmed QUIC setting');
			if (isSubscriptionAgent && effective.subscriptionUserAgent !== values.userAgent)
				throw new Error('unconfirmed subscription User-Agent');
			settings = effective;
			capture.update(settings, action === 'save_capture');
			if (isQuic) {
				setStatus(target, 'ready', settings.visionUdp443 ? 'QUIC через VPN включён.' : 'Действуют параметры профиля.');
				refreshConnection();
			} else if (isSubscriptionAgent) {
				setStatus(target, 'ready', 'User-Agent сохранён. Он будет использован при следующем обновлении подписки.');
			} else if (reading) {
				const message = !settings.editable ? errors.get('settings_busy')
					: !settings.networks.length ? 'Нет доступных интерфейсов LAN. Проверьте сеть и обновите список.'
					: !settings.networks.some(item => item.device === (settings.capture?.interface || 'br-lan'))
						? 'Текущий интерфейс LAN недоступен. Выберите доступную сеть.' : '';
				target.hidden = !message;
				if (message)
					setStatus(target, 'warning', message);
			} else {
				setStatus(target, 'ready', 'Настройки сохранены. Они вступят в силу при следующем подключении.');
				if (action === 'save_capture')
					refreshConnection();
			}
		} catch (error) {
			if (!isDns && (reading || refreshPending || error.name === 'AbortError'))
				settings = null;
			if (action === 'dns_settings' || unknownDns)
				dns.update(null);
			if (isQuic) {
				refreshPending = true;
				refreshConnection();
			}
			setStatus(target, 'error', error.name === 'AbortError' && !isDns
				? 'LuCI не ответил вовремя. Обновите настройки.' : failure);
		} finally {
			window.clearTimeout(timeout);
			busy = false;
			updateControls();
			if (refreshPending) {
				refreshPending = false;
				request('settings');
			} else if (dnsRefreshPending) {
				dnsRefreshPending = false;
				request('dns_settings');
			}
		}
	}

	return {
		node: E('div', { class: 'vpn-routing-settings' }, [
			subscriptionAgent.node, overview.node, quic.node, dns.node, capture.node, identity.node,
		]),
		async refresh() {
			await request('settings');
			await request('dns_settings');
		},
	};
}

function application() {
	const hint = text('p', 'vpn-routing-hint', '');
	const connection = connectionPanel();
	const settings = settingsPanel(connection.refresh);
	const tabs = [
		{ key: 'connection', title: 'Подключение', hint: 'Выберите сервер подписки или добавьте ссылку VLESS.', content: connection.node },
		{ key: 'settings', title: 'Настройки', hint: 'Маршрутизация, локальный DNS и устройства в сети.', content: settings.node },
	];
	const tablist = E('div', { class: 'vpn-routing-tabs', role: 'tablist', 'aria-label': 'Разделы VPN Routing' });

	function selectTab(index, focus) {
		tabs.forEach((tab, position) => {
			const selected = position === index;
			tab.button.setAttribute('aria-selected', selected ? 'true' : 'false');
			tab.button.tabIndex = selected ? 0 : -1;
			tab.panel.hidden = !selected;
		});
		hint.textContent = tabs[index].hint;
		if (tabs[index].key === 'settings') {
			connection.hideLink();
			settings.refresh();
		}
		if (focus)
			tabs[index].button.focus();
	}

	tabs.forEach((tab, index) => {
		const tabId = PREFIX + 'tab-' + tab.key;
		const panelId = PREFIX + 'panel-' + tab.key;
		tab.button = text('button', 'vpn-routing-tab', tab.title, {
			id: tabId, type: 'button', role: 'tab', 'aria-controls': panelId,
		});
		tab.panel = E('div', { id: panelId, role: 'tabpanel', 'aria-labelledby': tabId }, [tab.content]);
		tab.button.addEventListener('click', () => selectTab(index, false));
		tab.button.addEventListener('keydown', event => {
			let next;
			if (event.key === 'ArrowLeft' || event.key === 'ArrowRight')
				next = 1 - index;
			else if (event.key === 'Home' || event.key === 'End')
				next = event.key === 'Home' ? 0 : 1;
			else
				return;
			event.preventDefault();
			selectTab(next, true);
		});
		tablist.appendChild(tab.button);
	});
	selectTab(0, false);

	return E('div', { class: 'vpn-routing-preview' }, [
		E('link', { rel: 'stylesheet', href: L.resource('vpn-routing/preview.css') }),
		E('div', { class: 'vpn-routing-header' }, [
			E('div', { class: 'vpn-routing-heading' }, [
				text('h1', '', 'VPN-маршрутизация'), hint,
				text('a', 'vpn-routing-source-link', 'Исходный репозиторий', {
					href: 'https://github.com/gopnikgame/VLine.OpenWRT',
					target: '_blank', rel: 'noopener noreferrer',
				}),
			]),
		]),
		tablist,
		...tabs.map(tab => tab.panel),
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render() {
		return application();
	},
});
