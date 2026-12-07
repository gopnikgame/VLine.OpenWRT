'use strict';
'require view';
'require vpn-routing.common as common';
'require vpn-routing.connection as connectionView';
'require vpn-routing.settings as settingsView';

const { PREFIX, text } = common;

function application() {
	const hint = text('p', 'vpn-routing-hint', '');
	const connection = connectionView.create();
	const settings = settingsView.create(connection.refresh);
	const tabs = [
		{ key: 'connection', title: 'Подключение', hint: 'Выберите сервер подписки или добавьте ссылку VLESS.', content: connection.node },
		{ key: 'settings', title: 'Настройки', hint: 'Маршрутизация, локальный DNS и устройства в сети.', content: settings.node },
	];
	const tablist = E('div', { class: 'vpn-routing-tabs', role: 'tablist', 'aria-label': 'Разделы VPN Routing' });

	function selectTab(index, focus) {
		tabs.forEach((tab, position) => {
			const selected = position === index;
			tab.button.setAttribute('aria-selected', selected ? 'true' : 'false');
			tab.button.tabIndex = selected ? 0 : -1;
			tab.panel.hidden = !selected;
		});
		hint.textContent = tabs[index].hint;
		if (tabs[index].key === 'settings') {
			connection.hideLink();
			settings.refresh();
		}
		if (focus)
			tabs[index].button.focus();
	}

	tabs.forEach((tab, index) => {
		const tabId = PREFIX + 'tab-' + tab.key;
		const panelId = PREFIX + 'panel-' + tab.key;
		tab.button = text('button', 'vpn-routing-tab', tab.title, {
			id: tabId, type: 'button', role: 'tab', 'aria-controls': panelId,
		});
		tab.panel = E('div', { id: panelId, role: 'tabpanel', 'aria-labelledby': tabId }, [tab.content]);
		tab.button.addEventListener('click', () => selectTab(index, false));
		tab.button.addEventListener('keydown', event => {
			let next;
			if (event.key === 'ArrowLeft' || event.key === 'ArrowRight')
				next = 1 - index;
			else if (event.key === 'Home' || event.key === 'End')
				next = event.key === 'Home' ? 0 : 1;
			else
				return;
			event.preventDefault();
			selectTab(next, true);
		});
		tablist.appendChild(tab.button);
	});
	selectTab(0, false);

	return E('div', { class: 'vpn-routing-preview' }, [
		E('link', { rel: 'stylesheet', href: L.resource('vpn-routing/preview.css') }),
		E('div', { class: 'vpn-routing-header' }, [
			E('div', { class: 'vpn-routing-heading' }, [
				text('h1', '', 'VPN-маршрутизация'), hint,
				text('a', 'vpn-routing-source-link', 'Исходный репозиторий', {
					href: 'https://github.com/gopnikgame/VLine.OpenWRT',
					target: '_blank', rel: 'noopener noreferrer',
				}),
			]),
		]),
		tablist,
		...tabs.map(tab => tab.panel),
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render() {
		return application();
	},
});
