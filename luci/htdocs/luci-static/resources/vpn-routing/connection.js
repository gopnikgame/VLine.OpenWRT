'use strict';
'require baseclass';
'require vpn-routing.common as common';
'require vpn-routing.subscription as subscriptionView';
'require vpn-routing.reserve as reserveView';
'require vpn-routing.failover as failoverView';

const { PREFIX, text, setStatus, post, validServerId, validServerName, serverDetails } = common;

const failures = new Map(Object.entries({
	invalid_url: 'Нужна ссылка HTTPS на стандартном порту, без имени пользователя и пароля.',
	source_not_allowed: 'Источник подписки не подтверждён. Проверьте домен ссылки.',
	subscription_unavailable: 'Источник подписки не ответил. Проверьте ссылку и повторите запрос.',
	subscription_missing: 'Подписка не найдена. Обновите статус или добавьте ссылку заново.',
	unsupported_subscription: 'В подписке нет поддерживаемых серверов. Проверьте формат профилей и User-Agent в разделе «Настройки → Подписка».',
	hwid_limit_reached: 'Достигнут лимит устройств для этой подписки. Освободите место в списке устройств или обратитесь в поддержку.',
	hwid_rejected: 'Сервис подписки отклонил HWID роутера. Проверьте ссылку или обратитесь в поддержку.',
	hwid_unavailable: 'HWID роутера недоступен. Проверьте идентификатор во вкладке «Настройки».',
	subscription_busy: 'Сначала отключите VPN Routing, чтобы изменить подписку.',
	reserve_busy: 'Отключите VPN Routing или переключитесь на другой сервер, чтобы изменить профиль или правила Happ.',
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

function connectionPanel() {
	const subscription = subscriptionView.create(requestConnection, updateActions);
	const reserveEditor = reserveView.create(requestConnection, failures);
	const failover = failoverView.create(values => requestConnection('save_failover', values));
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
	const connectHelp = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'connect-help' });
	const status = text('p', 'vpn-routing-status', 'Уточняем состояние…', {
		id: PREFIX + 'connection-status', role: 'status', 'aria-atomic': 'true', 'data-state': 'busy',
	});
	const serverName = text('p', 'vpn-routing-connection-name', '', { hidden: '' });
	const activeDetails = text('p', 'vpn-routing-server-details', '', { hidden: '' });
	const activeServer = E('div', { class: 'vpn-routing-server-identity', hidden: '' }, [serverName, activeDetails]);
	const failoverStatus = text('p', 'vpn-routing-hint', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const notice = text('p', 'vpn-routing-hint', '', { role: 'status', hidden: '' });
	const refresh = text('button', 'vpn-routing-button', 'Обновить', { type: 'button', 'aria-label': 'Обновить статус подключения' });
	const sources = E('section', { class: 'vpn-routing-pane', 'aria-label': 'Источники подключения' }, [
		subscription.node, reserveEditor.node, controls,
		E('div', { class: 'vpn-routing-actions' }, [connect, check]), connectHelp, failover.node, notice,
	]);
	const result = E('section', { class: 'vpn-routing-pane vpn-routing-result', 'aria-labelledby': PREFIX + 'connection-title' }, [
		E('div', { class: 'vpn-routing-section-heading' }, [
			text('h2', '', 'Статус подключения', { id: PREFIX + 'connection-title' }), refresh,
		]),
		status, activeServer, failoverStatus,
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
	let subscriptionServers = null;
	let routeHelp = '';
	let reserve = null;
	let selected = '';
	let rows = new Map();
	let scan = null;

	function switching() {
		return connection?.state === 'connected' && rows.has(selected) && selected !== connection.serverId;
	}

	function updateActions() {
		const running = connection && connection.state !== 'disconnected';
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
		subscription.updateControls(connection, confirmed, hasSubscription, busy);
		reserveEditor.update(reserve, confirmed, busy, connection?.activeSource === 'reserve' && connection.state !== 'disconnected');
		check.hidden = !rows.size;
		check.disabled = busy || !rows.has(selected);
		checkAll.disabled = scan ? scan.cancelled : busy || !rows.size;
		checkAll.textContent = scan ? 'Остановить проверку' : 'Проверить все';
		connect.disabled = busy || !confirmed || ((!running || change) && (chooseRules || subscription.editing))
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
			row.input.setAttribute('aria-describedby', [row.details && row.info.id, row.source?.id, row.result.id,
				isActive && row.badge.id].filter(Boolean).join(' '));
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
		activeDetails.textContent = serverName.hidden ? ''
			: serverDetails(connection.serverDetails) || rows.get(connection.serverId)?.details || '';
		activeDetails.hidden = !activeDetails.textContent;
		activeServer.hidden = serverName.hidden;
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
			const details = serverDetails(server.details);
			const existing = rows.get(server.id);
			if (existing?.snapshot === server.snapshot && existing.name === server.name) {
				existing.details = existing.info.textContent = details;
				existing.info.hidden = !details;
				next.set(server.id, existing);
				continue;
			}
			const name = text('bdi', 'vpn-routing-server-name', server.name, { id: PREFIX + 'name-' + server.id });
			const info = text('span', 'vpn-routing-server-details', details, { id: PREFIX + 'details-' + server.id });
			info.hidden = !details;
			const result = text('span', 'vpn-routing-server-result', 'Не проверен', { id: PREFIX + 'head-' + server.id });
			const badge = text('span', 'vpn-routing-server-active', 'Активный', { id: PREFIX + 'active-' + server.id, hidden: '' });
			const source = server === reserve ? text('span', 'vpn-routing-server-source', 'Отдельный сервер', { id: PREFIX + 'source-' + server.id }) : null;
			const input = E('input', {
				type: 'radio', name: PREFIX + 'server', value: server.id, 'aria-labelledby': name.id,
			});
			const row = E('label', { class: 'vpn-routing-server-row' }, [
				input, E('span', { class: 'vpn-routing-server-identity' }, [name, info, ...(source ? [source] : []), badge]), result,
			]);
			input.addEventListener('change', () => {
				if (input.checked) {
					selected = server.id;
					updateActions();
				}
			});
			next.set(server.id, { input, node: row, result, badge, source, info, details, name: server.name, snapshot: server.snapshot });
		}
		rows = next;
		failover.setCatalog(rows, subscriptionServers?.snapshot);
		selected = rows.has(preferred) ? preferred : rows.has(fallback) ? fallback
			: connection && connection.state !== 'disconnected' ? '' : rows.keys().next().value || '';
		const nodes = Array.from(rows.values(), row => row.node);
		if (serverList.children.length !== nodes.length || nodes.some((row, i) => row !== serverList.children[i]))
			serverList.replaceChildren(...nodes);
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
		subscription.setCatalog(data);
		renderServers(preferred, fallback);
		if (connection)
			updateConnection();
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
		data.failover = failoverView.read(data.failover);
		if ((!selected || selected === connection?.serverId) && rows.has(data.serverId))
			selected = data.serverId;
		connection = data;
		confirmed = true;
		if (typeof data.hasSubscription === 'boolean')
			hasSubscription = data.hasSubscription;
		else if (data.subscription)
			hasSubscription = true;
		if (reserve?.snapshot !== saved?.snapshot || reserve?.name !== saved?.name ||
		    serverDetails(reserve?.details) !== serverDetails(saved?.details)) {
			reserve = saved ? { id: saved.id, snapshot: saved.snapshot, name: saved.name, details: saved.details } : null;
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

	function clearSubscription() {
		subscription.reset();
		loadedSubscription = false;
		setServers(null, selected, connection?.serverId);
	}

	function finishRemoval() {
		clearSubscription();
		setStatus(subscription.status, 'idle', 'Подписка удалена. Вставьте новую ссылку HTTPS.');
		subscription.focus();
	}

	async function requestConnection(action, values = {}, quiet = false) {
		const probing = action === 'probe';
		const reserveRoutingMutation = action === 'save_reserve_routing';
		const reserveMutation = action === 'save_reserve' || action === 'remove_reserve' || reserveRoutingMutation;
		const failoverMutation = action === 'save_failover';
		if (active || (scan && !probing))
			return false;
		const [busy, failed, deadline] = actions[action];
		const target = reserveRoutingMutation ? reserveEditor.routingStatus : reserveMutation ? reserveEditor.status : failoverMutation ? failover.status
			: action === 'subscription' ? subscription.status : status;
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
			let reply = await post(action, values, controller.signal);
			let data = await reply.json().catch(() => null);
			for (let retry = 0; probing && data?.error === 'operation_pending' && !scan?.cancelled && retry < 3; retry++) {
				await new Promise(resolve => window.setTimeout(resolve, 1000));
				if (scan?.cancelled)
					break;
				reply = await post(action, values, controller.signal);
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
						setStatus(subscription.status, 'idle', 'Загрузка подписки отменена.');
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
				subscription.setDraft(values.url || '');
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
					reserveEditor.finishRouting(Boolean(values.routingLink));
				} else if (reserveMutation) {
					if (action === 'save_reserve')
						reserveEditor.finishSave();
					setStatus(reserveEditor.status, 'ready', action === 'save_reserve' ? 'Сервер сохранён.' : 'Сервер удалён.');
				}
				if (failoverMutation)
					setStatus(failover.status, 'ready', data.failover.enabled ? 'Авторезерв сохранён.' : 'Авторезерв выключен.');
				if (action === 'connect' && rows.has(values.server)) {
					updateProbe(values.server, 'ready', 'Доступен', 'Контрольный HTTP HEAD при подключении');
					if (data.activeSource !== 'reserve')
						subscription.discardDraft();
				}
				if (action === 'remove_subscription') {
					finishRemoval();
				} else if (action === 'status' && data.hasSubscription === false && loadedSubscription) {
					clearSubscription();
				}
				if (!quiet && data.state === 'restoring')
					refreshWhileRestoring();
				if (action === 'status' && data.state !== 'disconnected' && data.hasSavedSubscription && (subscription.hasDraft || subscription.editing)) {
					subscription.setDraft('');
					subscription.hideLink();
				}
				if (action === 'status' && data.subscription && !subscription.hasDraft) {
					const info = data.subscription;
					subscription.updateMetadata(info);
					if (info.snapshot && (info.snapshot !== subscriptionServers?.snapshot ||
					    info.routingSource !== subscriptionServers?.routingSource ||
					    info.hasManualRouting !== subscriptionServers?.hasManualRouting)) {
						try {
							subscription.hideLink();
							setServers(info, selected, data.serverId);
							loadedSubscription = true;
						} catch {
							setStatus(subscription.status, 'error', 'Получите список серверов заново.');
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
		hideLink: subscription.conceal,
		refresh() {
			if (active || scan)
				refreshPending = true;
			else
				requestConnection('status');
		},
	};
}

return baseclass.extend({ create: connectionPanel });
