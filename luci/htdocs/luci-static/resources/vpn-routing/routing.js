'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, field, setStatus } = common;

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

function routingImporter(save) {
	const link = field('manual-routing-link', 'Ссылка на профиль', {
		rows: 3, placeholder: 'happ://routing/onadd/…',
		help: 'Поддерживаются Happ, Base64 и ссылки на профиль INCY по HTTPS.',
	});
	link.input.maxLength = 88 * 1024;
	const saveButton = text('button', 'vpn-routing-button vpn-routing-primary', 'Загрузить и сохранить', { type: 'submit' });
	const reason = text('p', 'vpn-routing-hint', 'Отключите VPN, чтобы сохранить профиль.', { hidden: '' });
	const feedback = text('p', 'vpn-routing-status', '', { role: 'status', 'aria-atomic': 'true', hidden: '' });
	const form = E('form', { class: 'vpn-routing-advanced-body' }, [
		link.node, reason, E('div', { class: 'vpn-routing-actions' }, [saveButton]), feedback,
	]);
	const node = E('details', { class: 'vpn-routing-advanced' }, [text('summary', '', 'Добавить свой профиль'), form]);
	let editable = false;
	let busy = false;

	function payload() {
		const value = link.input.value.trim().replace(/^(?:autorouting|routing):[ \t]+/i, '');
		const happ = value.match(/^(happ:\/\/routing\/(?:onadd|add)\/)?([A-Za-z0-9+/_-]+)={0,2}$/);
		if (happ) {
			const encoded = happ[2].replace(/\+/g, '-').replace(/\//g, '_');
			return { source: 'happ', routingLink: (happ[1] || '') + encoded };
		}
		if (value.startsWith('https://') || value.startsWith('incy://') || value.startsWith('://'))
			return { source: 'incy', routingLink: value };
		return null;
	}

	function sync() {
		saveButton.disabled = !editable || busy || !link.input.value.trim();
		link.input.disabled = busy;
	}

	link.input.addEventListener('input', () => {
		feedback.hidden = true;
		sync();
	});
	form.addEventListener('submit', event => {
		event.preventDefault();
		if (saveButton.disabled) return;
		const values = payload();
		if (values) save(values);
		else {
			feedback.hidden = false;
			setStatus(feedback, 'error', 'Вставьте ссылку Happ, Base64 или HTTPS-ссылку на профиль INCY.');
		}
	});

	return {
		node, feedback,
		update(settings, working) {
			editable = settings?.editable === true;
			busy = working;
			reason.hidden = settings?.editable !== false;
			sync();
		},
		finish() {
			link.input.value = '';
		},
	};
}

function routingOverview(refreshSettings, saveRouting) {
	const editor = routingImporter(saveRouting);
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
			status, hint, rules, editor.node,
		]),
		feedback: editor.feedback, finishImport: editor.finish,
		update(settings, busy) {
			editor.update(settings, busy);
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

return baseclass.extend({ readStatus: readRoutingStatus, create: routingOverview });
