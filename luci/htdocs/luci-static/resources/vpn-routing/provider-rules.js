'use strict';
'require baseclass';
'require vpn-routing.common as common';

const { PREFIX, text } = common;
const formats = values => ['happ', 'incy'].filter(value => Array.isArray(values) && values.includes(value));
const formatName = value => value === 'happ' ? 'Happ' : 'INCY';

function usableSources(owner) {
	const verified = formats(owner?.verifiedSources);
	const offered = Array.isArray(owner?.routingSources) ? formats(owner.routingSources) : verified;
	return verified.filter(source => offered.includes(source));
}

function profileNote(owner) {
	const notes = [];
	for (const source of formats(owner?.routingSources)) {
		const error = owner.profileErrors?.[source];
		if (!error) continue;
		const reason = error === 'storage_full' ? 'Недостаточно места для баз.'
			: error === 'memory_pressure' ? 'Недостаточно свободной оперативной памяти.'
			: error === 'timeout' ? 'Истекло время проверки конфигурации Xray.'
			: 'Новый профиль или его базы не прошли проверку.';
		const stamp = owner.verifiedAt?.[source];
		const checked = stamp ? new Date(typeof stamp === 'number' && stamp < 1e12 ? stamp * 1000 : stamp) : null;
		const date = checked && Number.isFinite(checked.getTime()) ? checked.toLocaleString('ru-RU') : '';
		notes.push(formatName(source) + '. ' + reason + (usableSources(owner).includes(source)
			? ' Доступна последняя проверенная версия' + (date ? ' от ' + date : '') + '.'
			: ' Проверенной версии пока нет.'));
	}
	return notes.join(' ');
}

function choiceValue(choice) {
	if (!choice) return '';
	if (choice.mode === 'provider') return 'provider:' + choice.providerId;
	return ['own', 'manual', 'none'].includes(choice.mode) ? choice.mode : '';
}

function rulesPanel(onChange, onSave) {
	const mode = E('select', { id: PREFIX + 'subscription-rules', class: 'vpn-routing-field vpn-routing-server-select' });
	const format = E('select', { id: PREFIX + 'routing-format', class: 'vpn-routing-field vpn-routing-server-select' });
	const formatField = E('div', { class: 'vpn-routing-form-field', hidden: '' }, [
		text('label', 'vpn-routing-label', 'Формат правил', { for: format.id }), format,
	]);
	const hint = text('p', 'vpn-routing-hint', '', { id: PREFIX + 'subscription-rules-help' });
	mode.setAttribute('aria-describedby', hint.id);
	const verification = text('p', 'vpn-routing-hint', '', { hidden: '' });
	const save = text('button', 'vpn-routing-button', 'Сохранить выбор правил', { type: 'button', hidden: '' });
	const label = text('label', 'vpn-routing-label', 'Правила при подключении', { for: mode.id });
	const node = E('div', { class: 'vpn-routing-form-field', hidden: '' }, [
		label, mode, formatField, hint, verification, save,
	]);
	let catalog = null;
	let providers = [];
	let current = '';
	let selectedFormat = '';
	let saved = null;
	let manual = false;
	let options = new Map();
	let available = [];
	let dirty = false;
	let busy = false;
	let viewingActive = false;
	const option = (value, label, disabled = false) => text('option', '', label, disabled ? { value, disabled: '' } : { value });

	function values() {
		if (!catalog || !options.get(current)?.enabled || (available.length && !available.includes(selectedFormat)))
			return null;
		const entry = options.get(current);
		return { routingMode: entry.mode, ...(entry.owner ? { routingProviderId: entry.owner } : {}),
			...(available.length ? { routingSource: selectedFormat } : {}) };
	}

	function drawFormats() {
		const entry = options.get(current);
		available = entry?.sources || [];
		const missing = Boolean(selectedFormat && !available.includes(selectedFormat));
		if (!selectedFormat && available.length === 1) selectedFormat = available[0];
		format.replaceChildren(...(available.length > 1 || missing ? [option('', missing ? 'Прежний формат недоступен' : 'Выберите формат')] : []),
			...available.map(source => option(source, formatName(source))));
		format.value = missing ? '' : selectedFormat;
		formatField.hidden = !available.length || (available.length === 1 && !missing);
		hint.textContent = !entry?.enabled ? 'Сохранённые правила недоступны. Выберите другой источник.'
			: entry.mode === 'none' ? 'Весь перехватываемый IPv4-трафик пойдёт через выбранный сервер.'
			: entry.mode === 'manual' ? 'Будут использованы ваш профиль и его базы маршрутизации.'
			: available.length > 1 && !selectedFormat ? 'Выберите один из предложенных форматов.'
			: 'Правила подписки «' + entry.name + '»' + (selectedFormat ? ' · ' + formatName(selectedFormat) : '') + '.';
		verification.textContent = [profileNote(catalog), entry?.owner ? profileNote(entry.provider) : ''].filter(Boolean).join(' ');
		verification.hidden = !verification.textContent;
		if (missing || (catalog?.rulesMissing && !dirty))
			hint.textContent = 'Прежние правила больше не предлагаются. Выберите проверенный профиль или явно укажите весь трафик через VPN.';
	}

	function drawChoices() {
		const own = formats(catalog?.routingSources);
		const verified = usableSources(catalog);
		options = new Map();
		if (!catalog) return;
		const name = providers.find(item => item.id === catalog.providerId)?.name || catalog.name;
		label.textContent = catalog.servers?.length ? 'Правила при подключении' : 'Правила подписки «' + name + '»';
		const items = [];
		function add(key, label, entry) {
			options.set(key, entry);
			items.push(option(key, label, !entry.enabled));
		}
		add('own', 'Правила этой подписки' + (own.length || verified.length ? '' : ' · Нет правил'),
			{ mode: 'own', name, sources: verified, enabled: verified.length > 0 });
		add('none', 'Весь трафик через VPN', { mode: 'none', enabled: true });
		for (const item of providers) {
			if (item.id === catalog.providerId) continue;
			const sources = usableSources(item);
			add('provider:' + item.id, 'Правила «' + item.name + '»' + (sources.length ? '' : ' · Нет правил'),
				{ mode: 'provider', owner: item.id, name: item.name, provider: item, sources, enabled: sources.length > 0 });
		}
		add('manual', 'Мой профиль' + (manual ? '' : ' · не настроен'), { mode: 'manual', enabled: manual });
		if (current && !options.has(current))
			add(current, 'Сохранённый источник недоступен', { enabled: false });
		if (!current || (catalog.rulesMissing && !dirty))
			items.unshift(option('', 'Выберите правила'));
		mode.replaceChildren(...items);
		mode.value = current;
		drawFormats();
	}

	function controls(visible, locked, isActive) {
		busy = locked;
		viewingActive = isActive;
		node.hidden = !visible || !catalog;
		mode.disabled = format.disabled = busy;
		save.hidden = viewingActive || !dirty;
		save.disabled = busy || !values();
	}

	mode.addEventListener('change', () => {
		current = mode.value;
		selectedFormat = '';
		dirty = true;
		drawFormats();
		onChange();
	});
	format.addEventListener('change', () => {
		selectedFormat = format.value;
		dirty = true;
		drawFormats();
		onChange();
	});
	save.addEventListener('click', () => {
		const payload = values();
		if (!busy && !viewingActive && payload) onSave(catalog.providerId, payload);
	});

	return {
		node, values, controls,
		setCatalog(data, list, manualAvailable, force) {
			const same = catalog && data && data.providerId === catalog.providerId;
			const choice = data?.routingChoice;
			const savedKey = [choice?.mode, choice?.providerId, choice?.source].join('|');
			if (!same || force || !dirty || savedKey !== saved) {
				dirty = false;
				current = choiceValue(choice);
				if (data?.rulesMissing) current = '';
				else if (!current || (current === 'own' && !formats(data?.routingSources).length && !formats(data?.verifiedSources).length && !choice?.source))
					current = formats(data?.routingSources).length || formats(data?.verifiedSources).length ? 'own' : 'none';
				selectedFormat = choice?.source || '';
			}
			saved = savedKey;
			catalog = data;
			providers = list;
			manual = manualAvailable === true;
			drawChoices();
		},
		get dirty() { return dirty; },
	};
}

return baseclass.extend({ create: rulesPanel });
