'use strict';
'require baseclass';

const PREFIX = 'vpn-routing-';
const EDITOR = { autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' };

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

function post(action, values, signal) {
	const body = new URLSearchParams(values);
	body.set('token', L.env.token);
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

function serverDetails(details) {
	if (!details || typeof details !== 'object')
		return '';
	const parts = [details.protocol, details.transport, details.security, details.format]
		.filter(value => typeof value === 'string' && value.length <= 48 &&
			/^[A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9 ()._+/-]*$/.test(value));
	if (details.tcpOnly === true)
		parts.push('только TCP');
	return parts.join(' · ');
}

function validIPv4(value) {
	return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(value) &&
		value.split('.').every(octet => Number(octet) <= 255);
}

return baseclass.extend({ PREFIX, text, setStatus, field, copyField, post, validServerName, validServerId, serverDetails, validIPv4 });
