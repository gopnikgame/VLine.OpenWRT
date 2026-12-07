'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, setStatus, validServerId, validServerName } = common;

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

return baseclass.extend({ read: readFailover, create: failoverPanel });
