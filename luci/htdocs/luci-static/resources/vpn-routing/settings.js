'use strict';
'require baseclass';
'require vpn-routing.common as common';
'require vpn-routing.routing as routingView';
'require vpn-routing.dns as dnsView';

const { PREFIX, text, field, setStatus, copyField, post, validIPv4 } = common;

const SOURCE_LIMIT = 32;

const SUBSCRIPTION_USER_AGENTS = [
	{ value: 'Happ/1.0', label: 'Happ' },
	{ value: 'VPN-Routing-OpenWrt/1.0', label: 'VPN Routing' },
];

const USER_AGENT_LIMIT = 128;

const USER_AGENT_HELP = 'Введите до 128 печатных символов ASCII. Пробелы допустимы внутри строки.';

const dnsMessages = {
	dns_settings: ['Загружаем DNS…', 'Не удалось получить текущий DNS. Обновите данные.'],
	check_dns: ['Проверяем текущий DNS…', 'Не удалось проверить DNS. Повторите запрос.'],
	apply_dns: ['Проверяем и применяем DNS…', 'Не удалось подтвердить применение DNS. Обновите данные.'],
};

function validDevice(value) {
	return typeof value === 'string' && /^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$/.test(value) && value !== 'lo';
}

function labelText(value) {
	return typeof value === 'string'
		? value.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, 96) : '';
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
	data.routingStatus = routingView.readStatus(data.routing, data.routingStatus);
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
	const overview = routingView.create(() => request('settings'), values => request('save_routing', values));
	const quic = quicPanel(values => request('save_quic', values));
	const subscriptionAgent = subscriptionAgentPanel(values => request('save_subscription_user_agent', values));
	const dns = dnsView.create(request);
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
		routing_invalid: 'Проверьте ссылку, правила профиля и версионные адреса баз DAT.',
		routing_download: 'Не удалось скачать профиль INCY. Проверьте HTTPS-ссылку.',
		routing_assets_download: 'Не удалось скачать GeoIP или GeoSite. Повторите попытку.',
		routing_assets_invalid: 'Контрольные суммы GeoIP или GeoSite не совпали.',
		routing_assets: 'На роутере отсутствуют проверенные базы GeoIP или GeoSite.',
		routing_check_failed: 'Xray отклонил профиль. Проверьте правила и категории GeoIP и GeoSite.',
		storage_full: 'На роутере недостаточно места для сохранения профиля и его баз.',
		timeout: 'Истекло время проверки профиля в Xray. Повторите попытку.',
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
		const isDns = Object.prototype.hasOwnProperty.call(dnsMessages, action);
		const isQuic = action === 'save_quic';
		const isRouting = action === 'save_routing';
		const isSubscriptionAgent = action === 'save_subscription_user_agent';
		const target = isDns ? dns.feedback : isQuic ? quic.feedback
			: isRouting ? overview.feedback : isSubscriptionAgent ? subscriptionAgent.feedback : capture.feedback;
		const controller = new AbortController();
		const timeout = window.setTimeout(() => controller.abort(), isRouting ? 60000 : isDns || isQuic ? 45000 : 10000);
		let failure = isDns ? dnsMessages[action][1] : isQuic ? 'Не удалось подтвердить применение QUIC.'
			: isRouting ? 'Не удалось подтвердить загрузку профиля. Обновите статус.'
			: reading ? 'Не удалось загрузить настройки. Обновите список.'
			: 'Не удалось подтвердить сохранение. Обновите настройки.';
		let unknownDns = action === 'apply_dns';
		busy = true;
		target.hidden = false;
		setStatus(target, 'busy', isDns ? dnsMessages[action][0] : isQuic ? 'Применяем настройку QUIC…'
			: isRouting ? 'Загружаем и проверяем профиль…' : reading ? 'Загружаем настройки…' : 'Сохраняем настройки…');
		updateControls();
		try {
			if (!L.env.token) {
				failure = 'Сессия LuCI недоступна. Откройте страницу заново.';
				throw new Error('no session');
			}
			const reply = await post(action, values, controller.signal);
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
				const effective = dnsView.read(data);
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
			if (isRouting && (effective.routing?.source !== values.source || effective.routing.fromSubscription))
				throw new Error('unconfirmed routing profile');
			settings = effective;
			capture.update(settings, action === 'save_capture');
			if (isQuic) {
				setStatus(target, 'ready', settings.visionUdp443 ? 'QUIC через VPN включён.' : 'Действуют параметры профиля.');
				refreshConnection();
			} else if (isRouting) {
				overview.finishImport();
				setStatus(target, 'ready', 'Профиль сохранён. Выберите «Мой профиль» в правилах подключения.');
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
			if (isQuic || (isRouting && error.name === 'AbortError')) {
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

return baseclass.extend({ create: settingsPanel });
