const express = require('express');
const fetch = require('node-fetch');

/**
 * VictoriaMetrics (single-node) sidecar over the REST API. Verified gotchas from
 * docs.victoriametrics.com:
 *  - NO auth by default; optional HTTP Basic (-httpAuth.username/password). We
 *    send Basic only when VM_USER/VM_PASSWORD are set. Some endpoints have their
 *    own ?authKey (delete/flags) — surfaced as an optional param.
 *  - Single-node uses ROOT /api/v1/* paths (NOT the cluster /select/0/prometheus
 *    prefix). Default port 8428.
 *  - Query endpoints return the Prometheus envelope {status, data:{resultType,
 *    result}}; instant = vector, range = matrix.
 *  - /health returns plain text "OK". /flags returns PLAIN TEXT (not JSON).
 *  - series selectors use match[] (the [] is required). delete_series REQUIRES
 *    match[] and is irreversible — we force POST.
 *  - import timestamps are MILLISECONDS. /api/v1/export returns JSON-LINES with
 *    NO {status,data} envelope.
 *
 * Env:
 *   VICTORIAMETRICS_BASE_URL   e.g. http://localhost:8428
 *   VM_USER + VM_PASSWORD      (optional) HTTP Basic
 */
function baseUrl() {
  const u = process.env.VICTORIAMETRICS_BASE_URL;
  if (!u) throw new Error('VICTORIAMETRICS_BASE_URL not set');
  return u.replace(/\/$/, '');
}
function authHeader() {
  if (process.env.VM_USER && process.env.VM_PASSWORD) {
    return 'Basic ' + Buffer.from(`${process.env.VM_USER}:${process.env.VM_PASSWORD}`).toString('base64');
  }
  return null;
}

async function vm(path, opts = {}) {
  const headers = { Accept: opts.accept || 'application/json', ...(opts.headers || {}) };
  const a = authHeader();
  if (a) headers.Authorization = a;
  let body;
  if (opts.raw !== undefined) { headers['Content-Type'] = opts.contentType || 'text/plain'; body = opts.raw; }
  const res = await fetch(`${baseUrl()}${path}`, { method: opts.method || 'GET', headers, body });
  const text = await res.text();
  if (!res.ok) {
    let msg = `VictoriaMetrics ${res.status}`;
    try { const j = JSON.parse(text); msg = j.error || j.errorType || msg; } catch (_e) { if (text) msg = text.slice(0, 200); }
    const err = new Error(msg); err.statusCode = res.status; err.code = 'victoriametrics_error';
    throw err;
  }
  if (res.status === 204) return { ok: true };
  if (opts.raw_response) return { text };
  try { return text ? JSON.parse(text) : { ok: true }; } catch (_e) { return { raw: text }; }
}

const tools = [
  {
    name: 'victoriametrics.getHealth',
    description: 'Check health (/health returns "OK").',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => vm('/health', { raw_response: true }),
  },
  {
    name: 'victoriametrics.instantQuery',
    description: 'Run an instant PromQL query. Returns a Prometheus vector.',
    input_schema: { type: 'object', required: ['query'], properties: { query: { type: 'string' }, time: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const q = new URLSearchParams({ query: p.query }); if (p.time) q.set('time', p.time); return vm(`/api/v1/query?${q}`); },
  },
  {
    name: 'victoriametrics.rangeQuery',
    description: 'Run a range PromQL query. start/end (Unix or RFC3339) + step required. Returns a matrix.',
    input_schema: { type: 'object', required: ['query', 'start', 'end', 'step'], properties: { query: { type: 'string' }, start: { type: 'string' }, end: { type: 'string' }, step: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const q = new URLSearchParams({ query: p.query, start: p.start, end: p.end, step: p.step }); return vm(`/api/v1/query_range?${q}`); },
  },
  {
    name: 'victoriametrics.listLabels',
    description: 'List all label names.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => vm('/api/v1/labels'),
  },
  {
    name: 'victoriametrics.listLabelValues',
    description: 'List the values of a label.',
    input_schema: { type: 'object', required: ['label'], properties: { label: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => vm(`/api/v1/label/${encodeURIComponent(p.label)}/values`),
  },
  {
    name: 'victoriametrics.listSeries',
    description: 'List time series matching a selector (match[] required, e.g. {job="x"}).',
    input_schema: { type: 'object', required: ['match'], properties: { match: { type: 'string' }, start: { type: 'string' }, end: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const q = new URLSearchParams(); q.append('match[]', p.match); if (p.start) q.set('start', p.start); if (p.end) q.set('end', p.end); return vm(`/api/v1/series?${q}`); },
  },
  {
    name: 'victoriametrics.importPrometheus',
    description: 'Import metrics in Prometheus exposition text format. Returns 204.',
    input_schema: { type: 'object', required: ['data'], properties: { data: { type: 'string', description: 'Prometheus text exposition' } } },
    required_scope: 'write',
    handler: (p) => vm('/api/v1/import/prometheus', { method: 'POST', raw: p.data }),
  },
  {
    name: 'victoriametrics.importJson',
    description: 'Import VM-native JSON-line data (timestamps are MILLISECONDS). Returns 204.',
    input_schema: { type: 'object', required: ['data'], properties: { data: { type: 'string', description: 'JSON lines' } } },
    required_scope: 'write',
    handler: (p) => vm('/api/v1/import', { method: 'POST', raw: p.data, contentType: 'application/json' }),
  },
  {
    name: 'victoriametrics.deleteSeries',
    description: 'Delete series matching a selector (IRREVERSIBLE). match[] required; authKey if -deleteAuthKey set.',
    input_schema: { type: 'object', required: ['match'], properties: { match: { type: 'string' }, authKey: { type: 'string' } } },
    required_scope: 'write',
    handler: (p) => { const q = new URLSearchParams(); q.append('match[]', p.match); if (p.authKey) q.set('authKey', p.authKey); return vm(`/api/v1/admin/tsdb/delete_series?${q}`, { method: 'POST' }); },
  },
  {
    name: 'victoriametrics.getTsdbStatus',
    description: 'Get TSDB cardinality status (series counts by metric/label).',
    input_schema: { type: 'object', properties: { topN: { type: 'integer' }, date: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const q = new URLSearchParams(); if (p.topN) q.set('topN', p.topN); if (p.date) q.set('date', p.date); return vm(`/api/v1/status/tsdb${q.toString() ? `?${q}` : ''}`); },
  },
  {
    name: 'victoriametrics.getActiveQueries',
    description: 'List currently running queries.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => vm('/api/v1/status/active_queries'),
  },
  {
    name: 'victoriametrics.getFlags',
    description: 'Get the non-default command-line flags (plain text).',
    input_schema: { type: 'object', properties: { authKey: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => vm(`/flags${p.authKey ? `?authKey=${encodeURIComponent(p.authKey)}` : ''}`, { raw_response: true }),
  },
  {
    name: 'victoriametrics.export',
    description: 'Export series as JSON-lines (no Prometheus envelope). match[] required.',
    input_schema: { type: 'object', required: ['match'], properties: { match: { type: 'string' }, start: { type: 'string' }, end: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const q = new URLSearchParams(); q.append('match[]', p.match); if (p.start) q.set('start', p.start); if (p.end) q.set('end', p.end); return vm(`/api/v1/export?${q}`, { raw_response: true }); },
  },
];

function loadPro() {
  try {
    const Pro = require('victoriametrics-ai-connect-pro');
    return typeof Pro === 'function' ? Pro({ vm }) : (Array.isArray(Pro) ? Pro : []);
  } catch (_e) { return []; }
}

function buildManifest(all) {
  return {
    protocol: 'servio/1.0',
    plugin: { slug: 'victoriametrics-ai-connect', name: 'VictoriaMetrics AI Connect', version: require('../package.json').version },
    tools: all.map((t) => ({ name: t.name, description: t.description, input_schema: t.input_schema, required_scope: t.required_scope })),
  };
}

function createApp() {
  const app = express();
  app.use(express.json({ limit: '20mb' }));
  const all = [...tools, ...loadPro()];
  const byName = Object.fromEntries(all.map((t) => [t.name, t]));
  app.get('/api/aiconnect-manifest', (req, res) => res.json(buildManifest(all)));
  app.post('/api/aiconnect-tools/:name', async (req, res) => {
    const t = byName[req.params.name];
    if (!t) return res.status(404).json({ success: false, code: 'not_found', error: 'Tool not found' });
    try { res.json({ success: true, data: await t.handler(req.body || {}) }); }
    catch (err) { res.status(err.statusCode || 500).json({ success: false, code: err.code || 'error', error: err.message }); }
  });
  app.get('/health', (req, res) => res.json({ ok: true, tools: all.length }));
  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3218);
  createApp().listen(port, '0.0.0.0', () => console.log(`VictoriaMetrics AI Connect on ${port}`));
}

module.exports = { createApp, vm, tools };
