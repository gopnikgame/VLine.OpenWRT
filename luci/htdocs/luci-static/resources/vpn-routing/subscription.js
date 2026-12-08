'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text, setStatus, field, copyField, post, validServerName } = common;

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

function subscriptionPanel(request, updateActions) {
	const subscriptionHelp = 'Вставьте HTTPS-ссылку на подписку. После сохранения она обновляется каждые 6 часов.';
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
	const listStatus = text('p', 'vpn-routing-hint', '', {
		id: PREFIX + 'server-status', role: 'status',
	});
	const form = E('form', { class: 'vpn-routing-connection-form', novalidate: '', 'aria-labelledby': PREFIX + 'subscription-title' }, [
		text('h2', '', 'Подписка', { id: PREFIX + 'subscription-title' }),
		card.node, url.node, E('div', { class: 'vpn-routing-actions' }, [getServers, revealInput, cancelEdit]), listStatus, manageSubscription,
	]);

	let catalogSummary = '';
	let editingLink = false;
	let draftUrl = '';
	let linkRequest = null;
	let busy = false;
	let removable = false;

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

	url.input.addEventListener('input', () => {
		if (busy)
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
			request('subscription', { saved: '1' });
			return;
		}
		resetLinkEditor();
		setStatus(listStatus, 'idle', catalogSummary);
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
			const reply = await post('subscription_link', {}, controller.signal);
			const data = await reply.json();
			const value = reply.ok && data?.ok === true && subscriptionUrl(data.url);
			if (!value)
				throw new Error('invalid subscription link');
			if (linkRequest === controller && manageSubscription.open && form.isConnected)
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

	form.addEventListener('submit', event => {
		event.preventDefault();
		if (getServers.disabled)
			return;
		hideLink();
		if (url.node.hidden && !draftUrl) {
			request('subscription', { saved: '1' });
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
		request('subscription', { url: value });
	});
	removeSubscription.addEventListener('click', () => {
		if (removable &&
		    window.confirm('Удалить ссылку подписки и список серверов с роутера?'))
			request('remove_subscription');
	});

	return {
		node: form,
		status: listStatus,
		get editing() { return editingLink; },
		get hasDraft() { return Boolean(draftUrl); },
		focus() { url.input.focus(); },
		hideLink,
		conceal() {
			hideLink();
			setInputVisibility(false);
		},
		setDraft(value) {
			draftUrl = value;
			resetLinkEditor();
		},
		discardDraft() {
			draftUrl = '';
		},
		reset() {
			hideLink();
			manageSubscription.open = false;
			draftUrl = '';
			resetLinkEditor();
		},
		updateMetadata: card.update,
		setCatalog(data) {
			card.update(data);
			catalogSummary = data?.savedOnly ? 'Сохранённый сервер подписки.'
				: data?.servers.length ? 'Серверов в подписке: ' + data.servers.length + '.'
				: data ? 'В подписке нет поддерживаемых серверов.' : '';
			catalogSummary = [catalogSummary, skippedSummary(data?.skipped)].filter(Boolean).join(' ');
			setStatus(listStatus, 'idle', catalogSummary);
		},
		updateControls(connection, confirmed, hasSubscription, working) {
			busy = working;
			const running = connection && connection.state !== 'disconnected';
			const subscriptionLocked = running && (connection.activeSource !== 'reserve' || connection.hasSavedSubscription);
			removable = confirmed && hasSubscription && (connection.state === 'disconnected'
				|| (connection.activeSource === 'reserve' && ['connected', 'restoring'].includes(connection.state)));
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
			removeSubscription.hidden = !removable;
			removeSubscription.disabled = busy;
			url.input.readOnly = busy || Boolean(subscriptionLocked);
			url.description.textContent = !subscriptionLocked ? subscriptionHelp
				: connection.activeSource === 'reserve' ? 'Для смены подписки удалите сохранённый источник.'
				: 'Для смены подписки сначала отключите VPN Routing.';
		},
	};
}

return baseclass.extend({ create: subscriptionPanel });
