'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, field, setStatus, validServerName } = common;

const HAPP_LINK_LIMIT = 88 * 1024;
const PROFILE_LIMIT = 65536;

function profileForForm(value) {
	if (value.length > PROFILE_LIMIT)
		return null;
	const bytes = new TextEncoder().encode(value);
	if (bytes.length > PROFILE_LIMIT)
		return null;
	if (new URLSearchParams({ link: value }).toString().length - 'link='.length <= 90000)
		return value;
	// Keep an UTF-8 profile below LuCI's form-body limit even after percent encoding.
	let binary = '';
	for (const byte of bytes)
		binary += String.fromCharCode(byte);
	return 'base64url:' + btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function reservePanel(request, failures) {
	const reserveName = field('reserve-name', 'Название сервера', { placeholder: 'Мой сервер' });
	reserveName.input.required = true;
	reserveName.input.maxLength = 160;
	const reserveLink = field('reserve-link', 'Ссылка или конфигурация сервера', {
		rows: 3, help: 'Подходят ссылки VLESS, Hysteria2, VMess, Trojan, Shadowsocks, SOCKS5 и HTTP(S), а также профили Xray в JSON, включая MASQUE и WireGuard. Для WireGuard можно вставить конфигурацию .conf целиком.',
	});
	reserveLink.input.required = true;
	reserveLink.input.setAttribute('autocorrect', 'off');
	const profileFile = E('input', { type: 'file', accept: '.conf,.json,.txt,text/plain,application/json', hidden: '' });
	const openFile = text('button', 'vpn-routing-button', 'Выбрать файл', {
		type: 'button', 'aria-describedby': reserveLink.description.id, 'aria-controls': reserveLink.input.id,
	});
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
		reserveHint, reserveName.node, reserveLink.node, profileFile,
		E('div', { class: 'vpn-routing-actions' }, [openFile, saveReserve, removeReserve]), reserveStatus,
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
		'aria-label': 'Правила отдельного сервера' }, [
		reserveRouting.node, E('div', { class: 'vpn-routing-actions' }, [saveReserveRouting, removeReserveRouting]), reserveRoutingStatus,
	]);
	const reserveEditor = E('details', { class: 'vpn-routing-advanced' }, [
		text('summary', '', 'Отдельный сервер', { id: PREFIX + 'reserve-title' }), reserveForm, reserveRoutingForm,
	]);
	let reserve = null;
	let reader = null;
	let locked = true;

	function clearReader() {
		if (reader) {
			reader.onload = reader.onerror = null;
			reader.abort();
			reader = null;
		}
		saveReserve.disabled = locked;
	}

	function profileError(message) {
		reserveLink.input.setAttribute('aria-invalid', 'true');
		reserveLink.input.setAttribute('aria-describedby', reserveLink.description.id + ' ' + reserveStatus.id);
		setStatus(reserveStatus, 'error', message);
		reserveLink.input.focus();
	}

	function clearProfileError() {
		reserveLink.input.removeAttribute('aria-invalid');
		reserveLink.input.setAttribute('aria-describedby', reserveLink.description.id);
	}

	openFile.addEventListener('click', () => profileFile.click());
	profileFile.addEventListener('change', () => {
		const file = profileFile.files[0];
		profileFile.value = '';
		clearReader();
		if (!file || locked)
			return;
		if (file.size > PROFILE_LIMIT) {
			profileError('Выберите файл размером до 64 КиБ.');
			return;
		}
		reader = new FileReader();
		saveReserve.disabled = true;
		reader.onload = () => {
			reserveLink.input.value = reader.result;
			reader = null;
			saveReserve.disabled = locked;
			clearProfileError();
			setStatus(reserveStatus, 'idle', 'Файл открыт. Проверьте профиль и сохраните сервер.');
			reserveLink.input.focus();
		};
		reader.onerror = () => {
			reader = null;
			saveReserve.disabled = locked;
			profileError('Не удалось прочитать файл. Откройте его ещё раз или вставьте текст.');
		};
		reader.readAsText(file, 'UTF-8');
	});
	reserveLink.input.addEventListener('input', () => {
		clearReader();
		clearProfileError();
		setStatus(reserveStatus, 'idle', '');
	});
	reserveName.input.addEventListener('input', () => {
		reserveName.input.removeAttribute('aria-invalid');
		reserveName.input.removeAttribute('aria-describedby');
	});

	reserveForm.addEventListener('submit', event => {
		event.preventDefault();
		if (saveReserve.disabled)
			return;
		const name = reserveName.input.value.trim();
		const profile = reserveLink.input.value.trim();
		if (!validServerName(name) || new TextEncoder().encode(name).length > 160) {
			reserveName.input.setAttribute('aria-invalid', 'true');
			reserveName.input.setAttribute('aria-describedby', reserveStatus.id);
			setStatus(reserveStatus, 'error', failures.get('invalid_reserve_name'));
			reserveName.input.focus();
		} else if (!profile) {
			profileError('Вставьте ссылку, JSON или конфигурацию WireGuard.');
		} else {
			const link = profileForForm(profile);
			if (link === null) {
				profileError('Размер профиля превышает 64 КиБ.');
				return;
			}
			clearProfileError();
			request('save_reserve', { name, link, ...(reserve ? { snapshot: reserve.snapshot } : {}) });
		}
	});
	removeReserve.addEventListener('click', () => {
		if (reserve && !removeReserve.disabled && window.confirm('Удалить отдельный сервер и его правила Happ?'))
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
		finishSave() {
			reserveLink.input.value = '';
			clearProfileError();
		},
		update(saved, confirmed, busy, reserveLocked) {
			if (reserve?.snapshot !== saved?.snapshot) {
				clearReader();
				reserveName.input.value = saved?.name || '';
				reserveLink.input.value = '';
				reserveRouting.input.value = '';
				clearProfileError();
				setStatus(reserveRoutingStatus, 'idle', '');
			}
			reserve = saved;
			locked = busy || !confirmed || reserveLocked;
			if (locked && reader)
				clearReader();
			reserveName.input.readOnly = reserveLink.input.readOnly = busy || reserveLocked;
			openFile.disabled = locked;
			saveReserve.disabled = locked || Boolean(reader);
			removeReserve.hidden = !reserve;
			removeReserve.disabled = locked;
			reserveHint.textContent = reserveLocked ? failures.get('reserve_busy')
				: reserve ? 'Чтобы заменить сервер, вставьте новый профиль или выберите файл.'
				: 'Добавьте сервер для подключения без подписки или для авторезерва.';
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
