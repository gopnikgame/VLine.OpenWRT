'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, field, setStatus, validServerName } = common;

const HAPP_LINK_LIMIT = 88 * 1024;

function reservePanel(request, failures) {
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
	let reserve = null;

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
			request('save_reserve', { name, link, ...(reserve ? { snapshot: reserve.snapshot } : {}) });
		}
	});
	removeReserve.addEventListener('click', () => {
		if (reserve && !removeReserve.disabled && window.confirm('Удалить сервер по ссылке и его правила Happ?'))
			request('remove_reserve', { snapshot: reserve.snapshot });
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
		request('save_reserve_routing', { snapshot: reserve.snapshot, routingLink });
	});
	removeReserveRouting.addEventListener('click', () => {
		if (reserve && !removeReserveRouting.disabled)
			request('save_reserve_routing', { snapshot: reserve.snapshot });
	});

	return {
		node: reserveEditor,
		status: reserveStatus,
		routingStatus: reserveRoutingStatus,
		update(saved, confirmed, busy, reserveLocked) {
			if (reserve?.snapshot !== saved?.snapshot) {
				reserveName.input.value = saved?.name || '';
				reserveLink.input.value = '';
				reserveRouting.input.value = '';
				setStatus(reserveRoutingStatus, 'idle', '');
			}
			reserve = saved;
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
		},
		finishRouting(hasRouting) {
			reserveRouting.input.value = '';
			setStatus(reserveRoutingStatus, 'ready', hasRouting
				? 'Правила применятся при подключении к этому серверу.' : 'Правила Happ удалены.');
		},
	};
}

return baseclass.extend({ create: reservePanel });
