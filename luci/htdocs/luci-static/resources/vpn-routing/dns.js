'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, field, setStatus, validIPv4 } = common;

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

return baseclass.extend({ read: readDnsSettings, create: dnsPanel });
