'use strict';
/**
 * VictoriaMetrics upstream client (single-node v1.1xx, Prometheus-compatible HTTP API). Optional HTTP Basic (-httpAuth.username / -httpAuth.password) - ONE operator credential. VictoriaMetrics has NO roles.
 *
 * ENV (operator only, never taken from a tool call):
 *   VICTORIAMETRICS_URL            base URL, e.g. http://127.0.0.1:8428 (a sub path is fine). VICTORIAMETRICS_BASE_URL (v1) is still read.
 *   VICTORIAMETRICS_USERNAME / VICTORIAMETRICS_PASSWORD   optional, both or none (memory only; sent only as the Basic header to the base URL; never returned, logged or put into an error message)
 *   VICTORIAMETRICS_HIDDEN_JOBS    comma separated job names: series, targets and metadata of these jobs are invisible
 *   VICTORIAMETRICS_HIDDEN_PAIRS   comma separated label=value pairs (e.g. team=finance): series carrying them are invisible
 *   VICTORIAMETRICS_HIDDEN_LABELS  comma separated label NAMES (e.g. customer_email): their values are removed from every answer and queries that mention them are refused
 *   VICTORIAMETRICS_MAX_RANGE_HOURS (24) - VICTORIAMETRICS_MIN_STEP_SECONDS (15) - VICTORIAMETRICS_MAX_POINTS (1000) - VICTORIAMETRICS_MAX_SERIES (200) - VICTORIAMETRICS_QUERY_TIMEOUT_SECONDS (10)
 *
 * ISOLATION (verified live, Deep Research round 456): the hide-list is enforced by VictoriaMetrics itself through `extra_filters[]` (every selector of the expanded query, WITH templates included), added by this client
 * to every query / series / labels call. There is no parse_query to verify a rewrite (and MetricsQL is not safely rewritable), so: (1) metricsql.js refuses constructs it cannot vouch for, (2) a CANARY proves at start
 * (and every 5 min) that the server really honours extra_filters - if not, every call is refused (fail closed) - (3) results are filtered and stripped again.
 * The client sends GET only to a fixed allow-list of 9 read paths (never /api/v1/export, /api/v1/admin/*, /snapshot/*, /-/reload, /api/v1/status/tsdb|active_queries|top_queries, /flags, /metrics, /api/v1/import*, vmui);
 * paths are built from typed segments, the final URL is re-parsed and refused unless its path is byte-identical; redirects are never followed; answers are capped in bytes; timeouts everywhere.
 */
const fetch = require('node-fetch');
const { words, check } = require('./metricsql');

const TIMEOUT_MS = 20000;
const MAX_BYTES = 6 * 1024 * 1024;
const CANARY_TTL_MS = 5 * 60 * 1000;
const fail = (message, code, statusCode) => Object.assign(new Error(message), { code, statusCode });
const bad = (m) => fail(m, 'validation_error', 422);
const arr = (x) => (Array.isArray(x) ? x : x === undefined || x === null ? [] : [x]);

const v = {
  text(val, k, max = 200, min = 1) {
    if (typeof val !== 'string' || val.length < min || val.length > max) throw bad(`${k} must be a string of ${min} to ${max} characters`);
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(val)) throw bad(`${k} contains control characters`); // eslint-disable-line no-control-regex
    return val;
  },
  int(val, k, min, max) { const n = typeof val === 'string' && /^-?\d{1,12}$/.test(val) ? Number(val) : val; if (!Number.isInteger(n) || n < min || n > max) throw bad(`${k} must be an integer ${min}..${max}`); return n; },
  oneOf(val, k, list) { if (typeof val !== 'string' || !list.includes(val)) throw bad(`${k} must be one of: ${list.join(', ')}`); return val; },
  label(val, k) { if (typeof val !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,99}$/.test(val)) throw bad(`${k} must be a label name (letters, digits, underscore)`); return val; },
  /** unix seconds (number or numeric string) or RFC 3339 -> unix seconds (number) */
  time(val, k) {
    let s;
    if (typeof val === 'number' && Number.isFinite(val)) s = val;
    else if (typeof val === 'string' && /^\d{1,10}(\.\d{1,3})?$/.test(val)) s = Number(val);
    else if (typeof val === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(val)) s = Date.parse(val) / 1000;
    else throw bad(`${k} must be unix seconds or an RFC 3339 time`);
    if (!Number.isFinite(s) || s < 946684800 || s > 4102444800) throw bad(`${k} is out of range (2000..2100)`);
    return s;
  },
  /** "15s", "1m", "2h" or a number of seconds -> seconds */
  step(val, k) {
    let s;
    if (typeof val === 'number') s = val;
    else if (typeof val === 'string' && /^\d{1,6}(\.\d{1,3})?$/.test(val)) s = Number(val);
    else if (typeof val === 'string') { const m = /^(\d{1,6})(ms|s|m|h)$/.exec(val); if (!m) throw bad(`${k} must be a duration such as 15s, 1m, 1h or a number of seconds`); s = Number(m[1]) * { ms: 0.001, s: 1, m: 60, h: 3600 }[m[2]]; }
    else throw bad(`${k} must be a duration such as 15s, 1m, 1h or a number of seconds`);
    if (!Number.isFinite(s) || s <= 0) throw bad(`${k} must be positive`);
    return s;
  },
};

/** the ONLY paths this client can call (all GET) */
const ALLOWED = new Set(['/health', '/query', '/query_range', '/series', '/labels', '/label/:name/values', '/targets', '/metadata']);
// Built in (not operator tunable): VictoriaMetrics exposes its own command line flags as the metric flag{name=...,value=...} (file paths of the data dir and the scrape config; verified live) and the data directory as the
// label path of the disk metrics. The flag metric is hidden by the same server-side filter; the path label is stripped from those metrics and from the label's values.
const BUILTIN = ['__name__!="flag"'];
const DISK_METRIC = /^vm_(free_disk_space_bytes|free_disk_space_limit_bytes|total_disk_space_bytes|fs_info|storage_is_read_only)$/;
const DISK_METRIC_SEL = '{__name__=~"vm_(free_disk_space_bytes|free_disk_space_limit_bytes|total_disk_space_bytes|fs_info|storage_is_read_only)"}';
const JOB_LABELS = ['job', 'scrape_job']; // verified live: VictoriaMetrics' own vm_promscrape_scrape_pool_targets{scrape_job=...} names every scrape pool
const csv = (x) => String(x || '').split(',').map((s) => s.trim()).filter(Boolean);
const num = (x, def, min, max) => { const n = Number(x); return Number.isFinite(n) && n >= min && n <= max ? n : def; };
const qstr = (s) => JSON.stringify(String(s));
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function config(env) {
  const jobs = csv(env.VICTORIAMETRICS_HIDDEN_JOBS); const labels = new Set(csv(env.VICTORIAMETRICS_HIDDEN_LABELS));
  const pairs = csv(env.VICTORIAMETRICS_HIDDEN_PAIRS).map((p) => { const i = p.indexOf('='); return i > 0 ? [p.slice(0, i).trim(), p.slice(i + 1).trim()] : null; }).filter(Boolean);
  const matchers = [...BUILTIN]; const operator = [];
  for (const label of JOB_LABELS) {
    if (jobs.length === 1) operator.push(`${label}!=${qstr(jobs[0])}`);
    else if (jobs.length > 1) operator.push(`${label}!~${qstr(jobs.map(reEsc).join('|'))}`);
  }
  for (const [k, val] of pairs) operator.push(`${k}!=${qstr(val)}`);
  matchers.push(...operator);
  return {
    base: String(env.VICTORIAMETRICS_URL || env.VICTORIAMETRICS_BASE_URL || '').replace(/\/+$/, ''), user: env.VICTORIAMETRICS_USERNAME || '', password: env.VICTORIAMETRICS_PASSWORD || '',
    hiddenJobs: new Set(jobs), hiddenLabels: labels, hiddenPairs: pairs, matchers, operatorMatchers: operator, active: operator.length > 0 || labels.size > 0,
    maxRangeSec: num(env.VICTORIAMETRICS_MAX_RANGE_HOURS, 24, 1, 720) * 3600, minStep: num(env.VICTORIAMETRICS_MIN_STEP_SECONDS, 15, 1, 3600), maxPoints: num(env.VICTORIAMETRICS_MAX_POINTS, 1000, 10, 5000),
    maxSeries: num(env.VICTORIAMETRICS_MAX_SERIES, 200, 1, 1000), timeoutSec: num(env.VICTORIAMETRICS_QUERY_TIMEOUT_SECONDS, 10, 1, 60),
  };
}

const isHiddenLabels = (c, m) => !!m && ((c.hiddenJobs.size > 0 && JOB_LABELS.some((k) => c.hiddenJobs.has(m[k]))) || c.hiddenPairs.some(([k, val]) => m[k] === val));
const strip = (c, m) => { const r = {}; const disk = DISK_METRIC.test((m || {}).__name__ || ''); for (const [k, val] of Object.entries(m || {})) if (!c.hiddenLabels.has(k) && !(disk && k === 'path')) r[k] = val; return r; };
const hiddenWords = (c) => [...c.hiddenJobs, ...c.hiddenLabels, ...c.hiddenPairs.map((p) => p[1])].filter((w) => w.length > 0);
const mentionsHidden = (c, text) => { const t = String(text || '').toLowerCase(); return hiddenWords(c).some((w) => t.includes(w.toLowerCase())); };
const clip = (s, n) => { const t = String(s === undefined || s === null ? '' : s); return t.length > n ? t.slice(0, n) + '...' : t; };
const scrub = (s) => String(s).replace(/\/\/[^/@\s"]+@/g, '//***@').replace(/(password|token|secret|key|authKey)=[^&\s"]+/gi, '$1=***');

function createClient(env = process.env) {
  const cfg = () => config(env);
  let canary = { at: 0, ok: false };

  async function get(apiPath, query, seg, raw) {
    if (!ALLOWED.has(apiPath)) throw fail('internal: path is not on the allow-list', 'internal_error', 500);
    const c = cfg();
    if (!c.base) throw fail('VICTORIAMETRICS_URL is not configured', 'config_error', 500);
    if (!!c.user !== !!c.password) throw fail('VICTORIAMETRICS_USERNAME and VICTORIAMETRICS_PASSWORD must be set together', 'config_error', 500);
    const baseUrl = new URL(c.base);
    const tail = apiPath === '/health' ? apiPath : '/api/v1' + apiPath.replace(':name', seg === undefined ? '' : encodeURIComponent(seg));
    const expected = baseUrl.pathname.replace(/\/+$/, '') + tail;
    const qs = new URLSearchParams();
    for (const [k, val] of Object.entries(query || {})) { if (val === undefined || val === null || val === '') continue; for (const x of arr(val)) qs.append(k, String(x)); }
    const url = `${c.base}${tail}${qs.toString() ? `?${qs}` : ''}`;
    const parsed = new URL(url);
    if (parsed.pathname !== expected || parsed.origin !== baseUrl.origin) throw bad('refused: the request path would leave the intended API endpoint');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    const headers = { Accept: 'application/json' }; if (c.user) headers.Authorization = 'Basic ' + Buffer.from(`${c.user}:${c.password}`).toString('base64');
    let res;
    try { res = await fetch(url, { method: 'GET', redirect: 'manual', signal: ctl.signal, headers }); } catch (e) { clearTimeout(timer); throw fail(`VictoriaMetrics is not reachable: ${e.name === 'AbortError' ? 'timeout' : 'connection failed'}`, 'upstream_unreachable', 502); }
    try {
      if ([301, 302, 303, 307, 308].includes(res.status)) throw fail(`VictoriaMetrics answered a redirect (${res.status})`, 'victoriametrics_error', 502);
      const chunks = []; let n = 0; let over = false;
      await new Promise((resolve, reject) => {
        res.body.on('data', (d) => { if (over) return; if (n + d.length > MAX_BYTES) { over = true; res.body.destroy(); reject(fail(`VictoriaMetrics answer is larger than ${MAX_BYTES} bytes`, 'too_large', 413)); return; } n += d.length; chunks.push(d); });
        res.body.on('end', resolve); res.body.on('close', resolve); res.body.on('error', (e) => (over ? resolve() : reject(e)));
      });
      const text = Buffer.concat(chunks).toString('utf8');
      if (res.status === 401) throw fail('VictoriaMetrics refused the service account (401)', 'upstream_auth_error', 502);
      if (res.status === 403) throw fail('Not allowed for the service account (403)', 'forbidden', 403);
      if (raw) return { ok: res.ok, text };
      let json; try { json = JSON.parse(text); } catch (_e) { throw fail(`VictoriaMetrics answered HTTP ${res.status} with a non-JSON body`, 'victoriametrics_error', 502); }
      if (json && json.status === 'error') {
        const t = String(json.errorType || '');
        const msg = clip(scrub(json.error), 240);
        if (/timeout|deadline|exceeded the (?:configured )?-search\.maxQueryDuration|too long/i.test(String(json.error))) throw fail('The query took too long (query timeout)', 'query_timeout', 504);
        if (t === '400' || t === 'bad_data' || res.status === 400 || res.status === 422) throw fail(`VictoriaMetrics refused the request: ${msg}`, 'validation_error', 422);
        if (t === '422' || t === 'execution') throw fail(`The query could not be executed: ${msg}`, 'query_error', 422);
        throw fail(`VictoriaMetrics error (${clip(t, 40)})`, 'victoriametrics_error', 502);
      }
      if (!res.ok) throw fail(`VictoriaMetrics answered HTTP ${res.status}`, 'victoriametrics_error', 502);
      return json;
    } catch (e) { if (e.code) throw e; throw fail('VictoriaMetrics answer could not be read', 'victoriametrics_error', 502); } finally { clearTimeout(timer); }
  }

  /** the one server-side hide filter, ANDed in a single {...}: {job!="x",scrape_job!="x",team!="finance"} (undefined when nothing is hidden) */
  const extra = () => { const c = cfg(); return c.matchers.length ? `{${c.matchers.join(',')}}` : undefined; };

  /** proves that this server honours extra_filters[] (an old or odd build would silently ignore the parameter and leak everything). Fail closed. */
  let inflight = null;
  async function assertFilterWorks() {
    if (canary.ok && Date.now() - canary.at < CANARY_TTL_MS) return;
    if (!inflight) inflight = runCanary().finally(() => { inflight = null; });
    return inflight;
  }
  async function runCanary() {
    const c = cfg();
    let ok = false;
    // a filter that no series can match: the answer must be empty although the query alone matches every series (errors of the upstream propagate as they are: unreachable stays 502, a refused parameter stays 422 - both fail closed)
    const none = await get('/query', { query: 'count({__name__=~".+"})', 'extra_filters[]': '{__name__="__sidecar_canary_no_such_metric__"}', timeout: '5s' });
    // and the real hide filter must never let a hidden series through
    const hidden = ['{__name__="flag"}'];
    if (c.hiddenJobs.size) hidden.push(`{job=~${qstr([...c.hiddenJobs].map(reEsc).join('|'))}}`);
    for (const [k, val] of c.hiddenPairs) hidden.push(`{${k}=${qstr(val)}}`);
    let leaked = false;
    for (const h of hidden) { const r = await get('/query', { query: `count(${h})`, 'extra_filters[]': extra(), timeout: '5s' }); if (arr(r.data && r.data.result).length) leaked = true; }
    ok = arr(none.data && none.data.result).length === 0 && !leaked;
    canary = { at: Date.now(), ok };
    if (!ok) throw fail('refused: the hide-list could not be verified on this VictoriaMetrics server', 'hide_list_error', 422);
  }

  /** PromQL / MetricsQL text -> the text to send (unchanged: the filter travels as extra_filters[]). Local checks + cost caps; the canary proves the server side. */
  async function guardQuery(query, opts = {}) {
    const c = cfg();
    v.text(query, 'query', 2000);
    for (const w of words(query)) if (c.hiddenLabels.has(w) || [...c.hiddenLabels].some((h) => w.includes(h))) throw bad('the query mentions a label that the operator hid');
    const info = check(query);
    if (info.maxRangeSec > c.maxRangeSec) throw bad(`a range selector or subquery is longer than ${c.maxRangeSec / 3600} hours`);
    if (info.minSubStepSec !== Infinity && info.minSubStepSec < c.minStep) throw bad(`a subquery step is smaller than ${c.minStep} seconds`);
    if (opts.selectorOnly && !/^\s*(?:[A-Za-z_:][A-Za-z0-9_:.]*)?\s*(?:\{[^{}]*\})?\s*$/.test(query)) throw bad('match[] must be a plain series selector such as up{job="x"}');
    await assertFilterWorks();
    return query;
  }

  /** a selector that restricts any series / label / metadata call to visible series (VictoriaMetrics needs at least one matcher) */
  const baseSelector = () => '{__name__=~".+"}';

  function filterResult(data) {
    const c = cfg(); if (!data || !data.result) return data;
    if (data.resultType === 'vector' || data.resultType === 'matrix') return { ...data, result: data.result.filter((s) => !isHiddenLabels(c, s.metric)).map((s) => ({ ...s, metric: strip(c, s.metric) })) };
    return data;
  }

  /** every data call: canary first, then the call with the server-side hide filter attached */
  async function read(apiPath, query, seg) { await assertFilterWorks(); const e = extra(); return get(apiPath, e ? { ...(query || {}), 'extra_filters[]': e } : query, seg); }

  return { cfg, get, read, extra, guardQuery, assertFilterWorks, baseSelector, filterResult, strip: (m) => strip(cfg(), m), isHidden: (m) => isHiddenLabels(cfg(), m), mentionsHidden: (t) => mentionsHidden(cfg(), t) };
}

module.exports = { DISK_METRIC_SEL, createClient, v, fail, bad, arr, clip, scrub, ALLOWED, config, isHiddenLabels, strip, mentionsHidden };
