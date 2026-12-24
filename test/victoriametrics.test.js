'use strict';
// node --test test/  - unit tests against a fake VictoriaMetrics (no network). Live run: /workspace/platforms/sidecar-instances/qa/plans/victoriametrics.js
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const kit = require('../src/lib/servio-sidecar-kit');
const { createApp } = require('../src/index');
const { v, ALLOWED, isHiddenLabels, config } = require('../src/services/vmApi');
const { tools } = require('../src/tools');
const { testUsers, listen, token, call } = require('./helpers');

const seen = []; const PW = 'svc-password-XYZ'; const AUTH = 'Basic ' + Buffer.from(`service:${PW}`).toString('base64');
const SERIES = [
  { __name__: 'flag', job: 'api', instance: 'a:1', name: 'storageDataPath', value: '/secret/dir/data' }, { __name__: 'vm_free_disk_space_bytes', job: 'api', instance: 'a:1', path: '/secret/dir/data' },
  { __name__: 'vm_http_requests_total', job: 'api', instance: 'a:1', path: '/api/v1/query' }, { __name__: 'up', job: 'api', instance: 'a:1', team: 'platform' }, { __name__: 'up', job: 'payroll', instance: 'p:1', team: 'hr' },
  { __name__: 'http_total', job: 'api', instance: 'a:1', route: '/x', customer_email: 'alice@example.test', team: 'platform' }, { __name__: 'ledger_total', job: 'api', instance: 'a:2', team: 'finance' },
  { __name__: 'salary_total', job: 'payroll', instance: 'p:1', employee: 'secret-employee', team: 'hr' },
  { __name__: 'vm_app_version', job: 'api', instance: 'a:1', short_version: 'v1.159.0', version: 'victoria-metrics-x-v1.159.0' },
  { __name__: 'vm_app_uptime_seconds', job: 'api', instance: 'a:1', _v: '77' }, { __name__: 'vm_promscrape_scrape_pool_targets', job: 'api', instance: 'a:1', scrape_job: 'payroll', status: 'up' },
  { __name__: 'vm_promscrape_scrape_pool_targets', job: 'api', instance: 'a:1', scrape_job: 'api', status: 'up' },
];
const matcherOk = (s, text) => { // {label op "v",...}
  const m = /^([A-Za-z_:]+)?(?:\{(.*)\})?$/.exec(text.trim()); if (!m) return true; if (m[1] && s.__name__ !== m[1]) return false;
  for (const x of (m[2] || '').split(/,(?=\w+(?:=|!=|=~|!~))/).filter(Boolean)) { const mm = /^(\w+)(=~|!~|!=|=)"(.*)"$/.exec(x.trim()); if (!mm) continue; const val = s[mm[1]] === undefined ? '' : s[mm[1]];
    const ok = mm[2] === '=' ? val === mm[3] : mm[2] === '!=' ? val !== mm[3] : mm[2] === '=~' ? new RegExp(`^(?:${mm[3]})$`).test(val) : !new RegExp(`^(?:${mm[3]})$`).test(val); if (!ok) return false; }
  return true;
};
let ignoreFilter = false; let errBody = null;
function upstream() {
  const srv = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization });
    const u = new URL(req.url, 'http://x'); const p = u.pathname; const send = (st, body) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.headers.authorization !== AUTH) return send(401, {});
    if (req.method !== 'GET') return send(405, {});
    if (errBody) return send(errBody.st, errBody.body);
    const ef = ignoreFilter ? [] : u.searchParams.getAll('extra_filters[]'); const vis = (s) => ef.every((f) => matcherOk(s, f));
    const ok = (data, extra) => send(200, { status: 'success', data, ...extra });
    if (p === '/health') { res.writeHead(200); return res.end('OK'); }
    if (p === '/api/v1/query' || p === '/api/v1/query_range') {
      const q = (u.searchParams.get('query') || '').trim(); const cm = /^count\((.*)\)$/.exec(q); const sel = (cm ? cm[1] : q);
      if (/^max\(vm_app_uptime_seconds\)$/.test(q)) { const r = SERIES.filter((s) => s.__name__ === 'vm_app_uptime_seconds' && vis(s)); return ok({ resultType: 'vector', result: r.length ? [{ metric: {}, value: [1, '77'] }] : [] }); }
      if (/^(sum|max|min)\(/.test(q)) return ok({ resultType: 'vector', result: [{ metric: {}, value: [1, '5'] }] });
      const rows = SERIES.filter((s) => matcherOk(s, sel.replace('{__name__=~".+"}', '')) && vis(s));
      if (cm) return ok({ resultType: 'vector', result: rows.length ? [{ metric: {}, value: [1, String(rows.length)] }] : [] });
      return ok({ resultType: p.endsWith('range') ? 'matrix' : 'vector', result: rows.map((s) => (p.endsWith('range') ? { metric: s, values: [[1, '1']] } : { metric: s, value: [1, '1'] })) });
    }
    if (p === '/api/v1/series') return ok(SERIES.filter((s) => u.searchParams.getAll('match[]').every((m) => matcherOk(s, m)) && vis(s)));
    if (p === '/api/v1/labels') return ok([...new Set(SERIES.filter((s) => vis(s)).flatMap((s) => Object.keys(s)))]);
    if (p.startsWith('/api/v1/label/')) { const n = decodeURIComponent(p.split('/')[4]); const ms = u.searchParams.getAll('match[]'); return ok([...new Set(SERIES.filter((s) => ms.every((m) => matcherOk(s, m)) && vis(s)).map((s) => s[n]).filter(Boolean))]); }
    if (p === '/api/v1/targets') return ok({ activeTargets: [
      { discoveredLabels: { __address__: 'secret' }, labels: { job: 'api', instance: 'a:1', team: 'platform' }, scrapePool: 'api', scrapeUrl: 'http://user:pw@a:1/metrics', lastError: '', lastScrape: 'ls', lastScrapeDuration: 0.1, lastSamplesScraped: 3, health: 'up' },
      { discoveredLabels: {}, labels: { job: 'payroll', instance: 'p:1', team: 'hr' }, scrapePool: 'payroll', scrapeUrl: 'http://p', lastError: 'Get "http://p:1/metrics": refused', health: 'down' },
      { discoveredLabels: {}, labels: { job: 'api', instance: 'a:2', team: 'finance' }, scrapePool: 'api', scrapeUrl: 'http://a2', lastError: '', health: 'up' }] });
    if (p === '/api/v1/metadata') return ok({ http_total: [{ type: 'counter', help: 'requests' }], salary_total: [{ type: 'counter', help: 'payroll paid' }], ledger_total: [{ type: 'counter', help: 'ledger' }], nothing_total: [{ type: 'gauge', help: 'no series at all' }] });
    return send(404, { status: 'error', error: 'unsupported path requested' });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}` })));
}
const HIDE = { VICTORIAMETRICS_HIDDEN_JOBS: 'payroll', VICTORIAMETRICS_HIDDEN_PAIRS: 'team=finance', VICTORIAMETRICS_HIDDEN_LABELS: 'customer_email' };
async function setup(extra = {}) {
  ignoreFilter = false; errBody = null;
  const up = await upstream();
  const app = createApp({ upstreamEnv: { VICTORIAMETRICS_URL: up.url, VICTORIAMETRICS_USERNAME: 'service', VICTORIAMETRICS_PASSWORD: PW, ...extra }, env: {}, dataDir: null, users: testUsers(kit), clients: kit.loadClients ? kit.loadClients({}) : undefined });
  const s = await listen(app); const tok = await token(s.base, { user: 'reader', scope: 'read' });
  return { up, s, tok, close: () => { s.srv.close(); up.srv.close(); } };
}
const run = async (x, name, body) => { const r = await call(x.s.base, `victoriametrics.${name}`, x.tok, body); return { status: r.status, text: await r.text() }; };
const data = (r) => JSON.parse(r.text).data;
const sentQuery = (re) => seen.filter((s) => re.test(s.url)).map((s) => new URL(s.url, 'http://x').searchParams);

test('manifest: 13 read-only tools, no write / export / admin tool', () => {
  const t = tools({ cfg: () => ({}) });
  assert.strictEqual(t.length, 13);
  for (const x of t) { assert.strictEqual(x.required_scope, 'read'); assert.strictEqual(x.input_schema.additionalProperties, false); assert.ok(x.annotations.readOnlyHint); }
  assert.ok(!t.some((x) => /^victoriametrics\.(delete|create|update|set|add|snapshot|reload|import|export|write|remove|admin|flush|force)/i.test(x.name)));
  assert.ok(!t.some((x) => /flags|tsdb|export|import|delete|snapshot|activeQueries|topQueries/i.test(x.name)));
});

test('no token -> 401; with token tools answer', async () => {
  const x = await setup();
  try { assert.strictEqual((await call(x.s.base, 'victoriametrics.getServerInfo', null, {})).status, 401); assert.strictEqual((await run(x, 'getServerInfo', {})).status, 200); } finally { x.close(); }
});

test('GET only, only allow-listed paths; the password goes only in the Basic header; export / admin / snapshot / flags / tsdb / active_queries / import / reload are never called', async () => {
  const x = await setup(HIDE);
  try {
    seen.length = 0; const now = 1798000000;
    for (const [n, b] of [['getServerInfo', {}], ['getMyProfile', {}], ['getStorageStats', {}], ['queryInstant', { query: 'up' }], ['queryRange', { query: 'up', start: now - 600, end: now, step: '30s' }], ['listSeries', { match: ['up'] }], ['listLabelNames', {}], ['listLabelValues', { label: 'job' }],
      ['listJobs', {}], ['listTargets', {}], ['searchMetrics', { pattern: 'http_.*' }], ['getTopMetricsBySeries', {}], ['getMetricMetadata', {}]]) assert.strictEqual((await run(x, n, b)).status, 200, n);
    const norm = (u) => { const p = new URL(u, 'http://x').pathname; return p.startsWith('/api/v1/label/') ? '/label/:name/values' : p.replace('/api/v1', ''); };
    assert.ok(seen.length > 20);
    for (const s of seen) { assert.strictEqual(s.method, 'GET'); assert.ok(ALLOWED.has(norm(s.url)), s.url); assert.ok(!s.url.includes(PW)); assert.ok(!/export|admin|snapshot|flags|status\/|import|reload|metrics\b|federate|vmui|series\/count|prometheus\/|select\//.test(new URL(s.url, 'http://x').pathname), s.url); assert.strictEqual(s.auth, AUTH); }
  } finally { x.close(); }
});

test('hide-list: VictoriaMetrics itself filters (extra_filters[] on EVERY data call); hidden series vanish; aggregation is over visible series only', async () => {
  const x = await setup(HIDE);
  try {
    seen.length = 0;
    const r = data(await run(x, 'queryInstant', { query: 'up' }));
    assert.deepStrictEqual(r.result.map((s) => s.metric.job), ['api']);
    const F = '{__name__!="flag",job!="payroll",scrape_job!="payroll",team!="finance"}';
    for (const sp of sentQuery(/\/api\/v1\/query\?/)) if (sp.get('query') !== 'count({__name__=~".+"})' && !/^count\(/.test(sp.get('query'))) assert.strictEqual(sp.get('extra_filters[]'), F);
    assert.strictEqual(data(await run(x, 'queryInstant', { query: 'ledger_total' })).series_count, 0);
    assert.strictEqual(data(await run(x, 'queryInstant', { query: 'salary_total' })).series_count, 0);
    assert.strictEqual(data(await run(x, 'queryInstant', { query: '{job="payroll"}' })).series_count, 0);
    assert.strictEqual(data(await run(x, 'queryInstant', { query: 'count(up)' })).result[0].value[1], '1');
    assert.ok(!(await run(x, 'queryInstant', { query: 'http_total' })).text.includes('alice@example.test'), 'hidden label value stripped');
    for (const q of ['http_total{customer_email="alice@example.test"}', 'sum by (customer_email) (http_total)', 'sort_by_label(http_total, "customer\\x5femail")', 'label_join(up, "x", ",", "customer_" + "email")', 'WITH (x = up) x', 'with(f(a)=a) f(up)', 'rate(up[3d])', 'rate(up[5i])'])
      assert.strictEqual((await run(x, 'queryInstant', { query: q })).status, 422, q);
    // label_set may relabel a visible series to the hidden job name: the result filter drops it (never shown)
    seen.length = 0; const ls = data(await run(x, 'queryInstant', { query: 'label_set(up, "job", "payroll")' })); assert.ok(Array.isArray(ls.result));
    const lj = data(await run(x, 'listLabelValues', { label: 'scrape_job' })); assert.deepStrictEqual(lj.values, ['api']);
    // built in: the flag metric (paths) is never visible, the data directory is stripped from the disk metrics and from the values of the label path
    assert.strictEqual(data(await run(x, 'queryInstant', { query: 'flag' })).series_count, 0);
    const dk = await run(x, 'queryInstant', { query: 'vm_free_disk_space_bytes' }); assert.strictEqual(data(dk).series_count, 1); assert.ok(!dk.text.includes('/secret/dir') && !('path' in data(dk).result[0].metric));
    assert.deepStrictEqual(data(await run(x, 'listLabelValues', { label: 'path' })).values, ['/api/v1/query']);
  } finally { x.close(); }
});

test('hide-list fails closed: a server that ignores extra_filters (canary) -> every call refused, nothing else executed', async () => {
  const x = await setup(HIDE);
  try {
    ignoreFilter = true; seen.length = 0;
    for (const [n, b] of [['queryInstant', { query: 'up' }], ['listSeries', { match: ['up'] }], ['listJobs', {}], ['listLabelNames', {}], ['getMetricMetadata', {}], ['getStorageStats', {}], ['getTopMetricsBySeries', {}]]) {
      const r = await run(x, n, b); assert.strictEqual(r.status, 422, n); assert.ok(r.text.includes('hide_list_error') || r.text.includes('hide-list'), n);
    }
    assert.ok(!seen.some((s) => /query=up($|&)/.test(s.url) && !/canary|count/.test(decodeURIComponent(s.url))));
    assert.ok(!seen.some((s) => s.url.startsWith('/api/v1/series') || s.url.startsWith('/api/v1/labels')));
  } finally { x.close(); }
});

test('hide-list: series, labels, label values, jobs, targets, metadata, metric search, cardinality', async () => {
  const x = await setup(HIDE);
  try {
    const s = data(await run(x, 'listSeries', { match: ['{__name__=~".+"}'] })); assert.ok(s.series.length > 3 && s.series.every((m) => m.job === 'api' && m.team !== 'finance' && !m.customer_email));
    const names = data(await run(x, 'listLabelNames', {})).names; assert.ok(!names.includes('customer_email') && !names.includes('employee'));
    assert.deepStrictEqual(data(await run(x, 'listLabelValues', { label: 'job' })).values, ['api']);
    assert.strictEqual((await run(x, 'listLabelValues', { label: 'customer_email' })).status, 422);
    assert.deepStrictEqual(data(await run(x, 'listJobs', {})).jobs, ['api']);
    const t = data(await run(x, 'listTargets', {})); assert.deepStrictEqual(t.targets.map((y) => y.instance), ['a:1']);
    assert.strictEqual(data(await run(x, 'listTargets', { job: 'payroll' })).count, 0); assert.strictEqual(data(await run(x, 'listTargets', { job: 'api' })).count, 1); assert.strictEqual(data(await run(x, 'listTargets', { health: 'down' })).count, 0);
    const all = (await run(x, 'listTargets', {})).text; for (const bad of ['secret', 'user:pw', 'scrapeUrl', 'discovered', 'payroll']) assert.ok(!all.includes(bad), bad);
    const md = data(await run(x, 'getMetricMetadata', {})).metrics.map((m) => m.metric); assert.deepStrictEqual(md, ['http_total']);
    assert.strictEqual(data(await run(x, 'getMetricMetadata', { metric: 'salary_total' })).count, 0);
    assert.deepStrictEqual(data(await run(x, 'searchMetrics', { pattern: 'http_.*' })).metrics, ['http_total']);
    assert.strictEqual((await run(x, 'searchMetrics', { pattern: '.*payroll.*' })).status, 422); assert.strictEqual((await run(x, 'searchMetrics', { pattern: 'a"b' })).status, 422); assert.strictEqual((await run(x, 'searchMetrics', { pattern: '(' })).status, 422);
    assert.strictEqual(data(await run(x, 'searchMetrics', { pattern: 'salary.*' })).count, 0);
  } finally { x.close(); }
});

test('without an operator hide-list only the built-in filter (flag metric) is sent and nothing else is filtered', async () => {
  const x = await setup();
  try {
    seen.length = 0;
    assert.strictEqual(data(await run(x, 'queryInstant', { query: 'up' })).series_count, 2);
    assert.ok(seen.filter((s) => /\/api\/v1\/query\?/.test(s.url) && !/query=count/.test(s.url)).every((s) => new URL(s.url, 'http://x').searchParams.get('extra_filters[]') === '{__name__!="flag"}'), 'only the built-in filter is sent');
    assert.deepStrictEqual(data(await run(x, 'listJobs', {})).jobs.sort(), ['api', 'payroll']);
  } finally { x.close(); }
});

test('cost caps: window, step, points, range selector, series - refused or truncated, odd values refused before the query runs', async () => {
  const x = await setup({ VICTORIAMETRICS_MAX_SERIES: '1' });
  try {
    seen.length = 0; const now = 1798000000;
    for (const b of [{ start: now - 90000, end: now, step: '1m' }, { start: now - 600, end: now, step: '5s' }, { start: now - 3600, end: now, step: '1s' }, { start: now, end: now - 5, step: '15s' }, { start: now - 600, end: now, step: 'abc' }, { start: 'x', end: now, step: '15s' }, { start: now - 86000, end: now, step: '15s' }])
      assert.strictEqual((await run(x, 'queryRange', { query: 'up', ...b })).status, 422, JSON.stringify(b));
    assert.strictEqual(seen.length, 0);
    assert.strictEqual((await run(x, 'queryInstant', { query: 'rate(up[3d])' })).status, 422);
    assert.strictEqual((await run(x, 'queryInstant', { query: 'max_over_time(up[2h:1s])' })).status, 422);
    assert.strictEqual((await run(x, 'queryInstant', { query: 'x'.repeat(2001) })).status, 422);
    const r = data(await run(x, 'queryInstant', { query: 'up' })); assert.strictEqual(r.series_count, 1); assert.ok(r.truncated);
    assert.ok(sentQuery(/\/api\/v1\/query\?/).some((sp) => sp.get('query') === 'up' && sp.get('timeout') === '10s'));
  } finally { x.close(); }
});

test('validation: odd parameters are refused before any upstream call', async () => {
  const x = await setup();
  try {
    seen.length = 0;
    for (const [n, b] of [['queryInstant', {}], ['queryInstant', { query: 'up', time: 'yesterday' }], ['queryInstant', { query: 'up', timeout: '1h' }], ['queryInstant', { query: 'up', extra_label: 'job=x' }], ['queryInstant', { query: 'up', 'extra_filters[]': '{}' }], ['listSeries', { match: [] }], ['listSeries', { match: ['a', 'b', 'c', 'd', 'e', 'f'] }], ['listSeries', { match: ['sum(up)'] }], ['listSeries', { match: ['up or x'] }],
      ['listSeries', { match: ['up'], limit: 0 }], ['listLabelValues', { label: 'a/b' }], ['listLabelValues', { label: '../x' }], ['listTargets', { health: 'x' }], ['getMetricMetadata', { metric: 'a b' }], ['getTopMetricsBySeries', { limit: 51 }], ['getServerInfo', { evil: 1 }], ['listLabelNames', { path: '/api/v1/export' }]])
      assert.strictEqual((await run(x, n, b)).status, 422, `${n} ${JSON.stringify(b)}`);
    assert.strictEqual(seen.length, 0);
  } finally { x.close(); }
});

test('answers never carry paths, host names, scrape URLs, credentials', async () => {
  const x = await setup(HIDE);
  try {
    let all = ''; for (const n of ['getServerInfo', 'getMyProfile', 'getStorageStats', 'listTargets', 'getMetricMetadata', 'listJobs', 'getTopMetricsBySeries']) all += (await run(x, n, {})).text;
    for (const bad of ['/secret/dir', 'secret-host', 'root@', PW, 'user:pw']) assert.ok(!all.includes(bad), bad);
  } finally { x.close(); }
});

test('upstream errors are generic', async () => {
  const x = await setup({ VICTORIAMETRICS_PASSWORD: 'wrong-pw' });
  try { const r = await run(x, 'getServerInfo', {}); assert.strictEqual(r.status, 502); assert.ok(!r.text.includes('wrong-pw')); } finally { x.close(); }
  const y = await setup();
  try {
    errBody = { st: 422, body: { status: 'error', errorType: '422', error: 'error when executing query: cannot read /secret/dir/x?authKey=abc123' } }; const r = await run(y, 'queryInstant', { query: 'up' }); assert.strictEqual(r.status, 422); assert.ok(!r.text.includes('abc123'));
    errBody = { st: 503, body: { status: 'error', errorType: '503', error: 'storage down at /secret/dir' } }; const r2 = await run(y, 'queryInstant', { query: 'up' }); assert.ok(r2.status >= 500); assert.ok(!r2.text.includes('/secret/dir'));
  } finally { y.close(); }
});

test('helpers', () => {
  assert.strictEqual(v.int('5', 'n', 1, 9), 5);
  assert.strictEqual(v.step('15s', 's'), 15); assert.strictEqual(v.step('2m', 's'), 120); assert.strictEqual(v.step(30, 's'), 30); assert.throws(() => v.step('1d', 's'));
  assert.ok(v.time('2026-12-24T01:00:00Z', 't') > 1.7e9); assert.throws(() => v.time('1', 't'));
  const c = config({ VICTORIAMETRICS_HIDDEN_JOBS: 'a.b,c', VICTORIAMETRICS_HIDDEN_PAIRS: 'team=f', VICTORIAMETRICS_HIDDEN_LABELS: 'x' });
  assert.deepStrictEqual(c.matchers.filter((m) => m.startsWith('job')), ['job!~"a\\\\.b|c"']); assert.ok(c.matchers.includes('scrape_job!~"a\\\\.b|c"') && c.matchers.includes('team!="f"'));
  assert.ok(isHiddenLabels(c, { job: 'c' }) && isHiddenLabels(c, { scrape_job: 'c' }) && isHiddenLabels(c, { team: 'f' }) && !isHiddenLabels(c, { job: 'ok' }));
  assert.strictEqual(config({ VICTORIAMETRICS_BASE_URL: 'http://x/' }).base, 'http://x');
});
