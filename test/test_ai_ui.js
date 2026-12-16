// Run with: node test/test_ai_ui.js
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..');
const providerSource = fs.readFileSync(path.join(root, 'web', 'static', 'js', 'ai_provider.js'), 'utf8');

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

function response(data, ok = true) {
  return { ok, status: ok ? 200 : 500, json: async () => data, text: async () => String(data) };
}

function harness() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) {
      const classes = new Set();
      elements.set(id, {
        id, disabled: true, title: '', children: [],
        classList: {
          add: (...names) => names.forEach(name => classes.add(name)),
          remove: (...names) => names.forEach(name => classes.delete(name)),
          contains: name => classes.has(name),
          toggle: (name, force) => {
            const add = force === undefined ? !classes.has(name) : force;
            if (add) classes.add(name); else classes.delete(name);
            return add;
          },
        },
        appendChild(child) { this.children.push(child); },
        addEventListener() {},
        querySelectorAll() { return []; },
      });
    }
    return elements.get(id);
  }
  const main = element('ai-analysis-btn');
  const toggle = element('ai-split-toggle');
  const menu = element('ai-provider-menu');
  const group = element('ai-split');
  group.querySelector = () => toggle;
  menu.parentElement = group;
  toggle.parentElement = group;
  const document = {
    getElementById: element,
    querySelector: selector => selector === '.ai-split-toggle' ? toggle : null,
    createElement: () => element(`created-${elements.size}`),
  };
  const intervals = [];
  function $(selector) {
    if (selector === document) return { ready() {} };
    const el = typeof selector === 'string' ? element(selector) : selector;
    return {
      html(value) { if (value !== undefined) el.html = value; return this; },
      text(value) { if (value !== undefined) el.textContent = value; return this; },
      prop(name, value) { el[name] = value; return this; },
      addClass(name) { el.classList.add(name); return this; },
      removeClass(name) { el.classList.remove(name); return this; },
      hide() { return this; },
      append() { return this; },
      find() { return { length: 0 }; },
      on() { return this; },
    };
  }
  const context = {
    document, $, console: { log() {}, error() {}, warn() {} },
    localStorage: { getItem() { return null; }, setItem() {} },
    setInterval(fn) { intervals.push(fn); return intervals.length; },
    clearInterval() {},
    namespaceReportTabs() {},
    getCsrfToken() { return 'csrf'; },
  };
  context.window = context;
  vm.createContext(context);
  vm.runInContext(providerSource, context);
  return { context, main, toggle, element, intervals };
}

function loadTemplateScript(context, file, name, data) {
  const html = fs.readFileSync(path.join(root, 'web', 'templates', file), 'utf8');
  const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)]
    .map(match => match[1]).find(text => text.includes(`const ${name} =`));
  assert.ok(script, `Missing ${name} script`);
  const rendered = script
    .replace(/\{\{\s*data\.jobs\s*\|\s*tojson\s*\}\}/g, JSON.stringify(data.jobs || []))
    .replace(/\{\{\s*data\.analyzers\s*\|\s*tojson\s*\}\}/g, JSON.stringify(data.analyzers || []))
    .replace(/\{\{\s*data\.fuco\.tlp[^}]*\}\}/g, '1')
    .replace(/\{\{\s*data\.fuco\.pap[^}]*\}\}/g, '1')
    .replace(/\{\{\s*data\.fuco\.question\s*\}\}/g, 'example.test')
    .replace(/\{\{\s*data\.fuco\.datatype\s*\}\}/g, 'domain');
  vm.runInContext(rendered, context, { filename: file });
}

async function initializeProviders(h, count = 2) {
  const providers = Array.from({ length: count }, (_, i) => ({
    id: `provider${i}`, label: `Provider ${i}`, available: true,
  }));
  h.context.fetch = async () => response({ providers, default: 'provider0' });
  await h.context.FucoAiProvider.init('ai-provider-menu');
}

async function testProviderButtons() {
  for (const file of ['report_async.html', 'all_reports.html']) {
    const html = fs.readFileSync(path.join(root, 'web', 'templates', file), 'utf8');
    const main = html.match(/<button[^>]*id="ai-analysis-btn"[^>]*>/)[0];
    const toggle = html.match(/<button[^>]*class="[^"]*ai-split-toggle[^"]*"[^>]*>/)[0];
    assert.match(main, /\bdisabled\b/);
    assert.match(toggle, /\bdisabled\b/);
    assert.doesNotMatch(toggle, /\bd-none\b/);
  }
  const h = harness();
  await initializeProviders(h);
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  assert.equal(h.toggle.classList.contains('d-none'), false);
  h.context.FucoAiProvider.setReady(true);
  assert.equal(h.main.disabled, false);
  assert.equal(h.toggle.disabled, false);
  h.context.FucoAiProvider.setBusy(true);
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  h.context.FucoAiProvider.setBusy(false);
  assert.equal(h.toggle.disabled, false);

  const single = harness();
  await initializeProviders(single, 1);
  single.context.FucoAiProvider.setReady(true);
  assert.equal(single.main.disabled, false);
  assert.equal(single.toggle.classList.contains('d-none'), true);

  const unavailable = harness();
  unavailable.context.fetch = async () => { throw new Error('unavailable'); };
  await unavailable.context.FucoAiProvider.init('ai-provider-menu');
  unavailable.context.FucoAiProvider.setReady(true);
  assert.equal(unavailable.main.disabled, true);
}

async function testCachedReports() {
  const h = harness();
  await initializeProviders(h);
  loadTemplateScript(h.context, 'all_reports.html', 'jobs', {
    jobs: [{ id: 'one', status: 'Success' }, { id: 'two', status: 'Success' }],
  });
  const second = deferred();
  const secondTaxonomy = deferred();
  h.context.fetch = async url => {
    if (url === '/getAnalysis?JobId=two') return second.promise;
    if (url === '/getShort?JobId=two') return secondTaxonomy.promise;
    return response('<div>report</div>');
  };
  const loading = h.context.loadAllReports();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  second.resolve(response('<div>report</div>'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  secondTaxonomy.resolve(response(''));
  await loading;
  assert.equal(h.main.disabled, false);
  assert.equal(h.toggle.disabled, false);

  const retry = deferred();
  h.context.fetch = async url => url.startsWith('/getAnalysis') ? retry.promise : response('');
  const reloading = h.context.loadReport('one');
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  retry.resolve(response('error', false));
  await reloading;
  assert.equal(h.main.disabled, true);
  assert.equal(h.element('ai-reports-error').classList.contains('d-none'), false);
  h.context.fetch = async () => response('<div>report</div>');
  await h.context.loadAllReports();
  assert.equal(h.main.disabled, false);
  assert.equal(h.toggle.disabled, false);
  assert.equal(h.element('ai-reports-error').classList.contains('d-none'), true);

  const aiRequest = deferred();
  h.context.renderAiStatus = () => {};
  h.context.fetch = () => aiRequest.promise;
  const analysis = h.context.runAiAnalysis();
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  aiRequest.resolve(response({ error: 'test error' }, false));
  await analysis;
  assert.equal(h.main.disabled, false);
  assert.equal(h.toggle.disabled, false);
}

async function testNewAnalysis() {
  const h = harness();
  await initializeProviders(h);
  loadTemplateScript(h.context, 'report_async.html', 'analyzers', { analyzers: ['A', 'B'] });
  vm.runInContext('submittedCount = 2; jobsMap.A = "one"; jobsMap.B = "two";', h.context);
  const second = deferred();
  let secondPolls = 0;
  h.context.fetch = async url => {
    if (url === '/api/poll_job/two') {
      secondPolls++;
      return second.promise;
    }
    if (url.startsWith('/api/poll_job/')) return response({ status: 'success' });
    return response('<div>report</div>');
  };
  h.context.pollJob('A', 'one');
  h.context.pollJob('B', 'two');
  await h.intervals[0]();
  const polling = h.intervals[1]();
  await h.intervals[1]();
  assert.equal(secondPolls, 1);
  assert.equal(h.main.disabled, true);
  assert.equal(h.toggle.disabled, true);
  second.resolve(response({ status: 'success' }));
  await polling;
  assert.equal(h.main.disabled, false);
  assert.equal(h.toggle.disabled, false);

  const failed = harness();
  await initializeProviders(failed);
  loadTemplateScript(failed.context, 'report_async.html', 'analyzers', { analyzers: ['A'] });
  vm.runInContext('submittedCount = 1; jobsMap.A = "one";', failed.context);
  failed.context.markJobError('A', 'Polling error');
  assert.equal(failed.main.disabled, true);
  assert.equal(failed.toggle.disabled, true);
}

(async () => {
  await testProviderButtons();
  await testCachedReports();
  await testNewAnalysis();
  console.log('AI button state tests passed');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
