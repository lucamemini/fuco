/* AI provider selector: fills a split-button dropdown menu from /api/ai/providers.
   Only available providers are listed; the arrow is hidden when there is nothing to choose. */
window.FucoAiProvider = (function () {
  const STORAGE_KEY = 'fuco.ai.provider';
  let current = null;
  let ready = false;
  let busy = false;
  let providerCount = 0;
  let providersLoaded = false;

  function stored() {
    try { return localStorage.getItem(STORAGE_KEY) || null; } catch (e) { return null; }
  }

  const labels = {};

  function label(id) {
    return labels[id] || id;
  }

  function selected() {
    return current || stored();
  }

  function syncButtons() {
    const main = document.getElementById('ai-analysis-btn');
    const toggle = document.querySelector('.ai-split-toggle');
    const enabled = ready && !busy && providersLoaded && providerCount > 0;
    if (main) {
      main.disabled = !enabled;
      main.title = providersLoaded && providerCount === 0 ? 'No AI providers available' : '';
    }
    if (toggle) {
      toggle.disabled = !enabled || providerCount < 2;
      if (toggle.disabled && window.bootstrap) {
        const dropdown = window.bootstrap.Dropdown.getInstance(toggle);
        if (dropdown) dropdown.hide();
      }
    }
  }

  function setReady(value) {
    ready = Boolean(value);
    syncButtons();
  }

  function setBusy(value) {
    busy = Boolean(value);
    syncButtons();
  }

  function canAnalyze() {
    return ready && !busy && providersLoaded && providerCount > 0;
  }

  function renderMenu(menu, providers, onChange, toggle) {
    menu.innerHTML = '';
    providers.forEach(function (p) {
      const li = document.createElement('li');
      const item = document.createElement('button');
      item.type = 'button';
      item.className = 'dropdown-item' + (p.id === current ? ' active' : '');
      item.textContent = p.label;
      item.addEventListener('click', function () {
        if (p.id === current) return;
        current = p.id;
        try { localStorage.setItem(STORAGE_KEY, current); } catch (e) { /* storage unavailable */ }
        toggle.title = 'AI engine: ' + p.label;
        renderMenu(menu, providers, onChange, toggle);
        if (typeof onChange === 'function') onChange(current);
      });
      li.appendChild(item);
      menu.appendChild(li);
    });
  }

  async function init(menuId, onChange) {
    const menu = document.getElementById(menuId || 'ai-provider-menu');
    if (!menu) return;
    const toggle = menu.parentElement.querySelector('.ai-split-toggle');

    try {
      const response = await fetch('/api/ai/providers');
      if (!response.ok) throw new Error('providers unavailable');
      const data = await response.json();
      const providers = (data.providers || []).filter(function (p) { return p.available; });
      providerCount = providers.length;

      (data.providers || []).forEach(function (p) { labels[p.id] = p.label; });
      const ids = providers.map(function (p) { return p.id; });
      current = [stored(), data.default].find(function (id) { return ids.indexOf(id) !== -1; }) || ids[0] || null;

      if (toggle) {
        const label = (providers.find(function (p) { return p.id === current; }) || {}).label;
        toggle.title = label ? 'AI engine: ' + label : 'Select AI engine';
        toggle.classList.toggle('d-none', providers.length < 2);
        toggle.parentElement.classList.toggle('has-menu', providers.length >= 2);
        renderMenu(menu, providers, onChange, toggle);
      }
    } catch (e) {
      console.error('Unable to load AI providers:', e);
      providerCount = 0;
      if (toggle) toggle.classList.add('d-none');
    } finally {
      providersLoaded = true;
      syncButtons();
    }
  }

  return { init: init, selected: selected, label: label, setReady: setReady, setBusy: setBusy, canAnalyze: canAnalyze };
})();
