'use strict';
/**
 * VictoriaMetrics AI Connect - core (free) tools. READ ONLY: every tool has required_scope 'read'. Importing / writing samples, deleting series, snapshots, reload, export and the admin API belong to the Pro package
 * (separate; user confirmation there) - none of them exists in this client. Built against VictoriaMetrics single-node v1.159.0 - Deep Research round 456; every endpoint was called live.
 * ISOLATION (verified live): VictoriaMetrics has no roles - any login can query any series, and there is NO parse_query to verify a rewrite. The operator hide-list (VICTORIAMETRICS_HIDDEN_JOBS / _PAIRS / _LABELS,
 * see services/vmApi.js) is enforced by VictoriaMetrics itself through extra_filters[] on every call, proven by a canary, plus result filtering. Cost caps: range, step, points, series, timeout.
 * NOT offered (secrets, topology or other users' data): /api/v1/status/tsdb (verified live: ignores the filter without match[] and lists label names of hidden series), /api/v1/status/active_queries and top_queries
 * (queries of other users), /flags (paths), /metrics, /api/v1/export (raw samples of any series, no filter), /api/v1/series/count, scrape URLs, discovered labels, the admin API (delete_series), /snapshot/*, /-/reload, vmui.
 */
const { v, bad, arr, clip, scrub, DISK_METRIC_SEL } = require('./services/vmApi');

const intIn = (p, k, def, min, max) => (p[k] === undefined || p[k] === null || p[k] === '' ? def : v.int(p[k], k, min, max));
const TOP = 500;

function tools(api) {
  const T = [];
  const add = (name, description, properties, required, handler) => T.push({
    name: `victoriametrics.${name}`, description, required_scope: 'read',
    input_schema: { type: 'object', properties, required, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false },
    handler: async (params) => {
      const p = params || {};
      for (const k of Object.keys(p)) if (!Object.prototype.hasOwnProperty.call(properties, k) && k !== 'confirmation_id') throw bad(`unknown parameter: ${k}`);
      return handler(p);
    },
  });
  const matches = (p) => { if (p.match === undefined || p.match === null) return []; const m = typeof p.match === 'string' ? [p.match] : p.match; if (!Array.isArray(m) || m.length < 1 || m.length > 5) throw bad('match must be 1 to 5 series selectors'); return m.map((x) => v.text(x, 'match', 500)); };
  const window = (p, c) => {
    const now = Date.now() / 1000;
    const end = p.end === undefined ? now : v.time(p.end, 'end'); const start = p.start === undefined ? end - 3600 : v.time(p.start, 'start');
    if (start >= end) throw bad('start must be before end');
    if (end - start > c.maxRangeSec) throw bad(`the window may not be longer than ${c.maxRangeSec / 3600} hours`);
    return { start, end };
  };
  const warnings = (j) => arr(j.warnings).concat(arr(j.infos)).filter((w) => !api.mentionsHidden(w)).map((w) => clip(scrub(w), 200)).slice(0, 5);
  const shapeResult = (c, j) => {
    const d = api.filterResult(j.data);
    if (Array.isArray(d.result)) { const total = d.result.length; const result = d.result.slice(0, c.maxSeries); return { result_type: d.resultType, series_count: result.length, truncated: total > result.length, result, warnings: warnings(j) }; }
    return { result_type: d.resultType, result: d.result, warnings: warnings(j) };
  };
  /** an internal (never caller supplied) query through the same guard, for the summary tools */
  const instant = async (c, query) => { const text = await api.guardQuery(query); return api.filterResult((await api.read('/query', { query: text, timeout: `${c.timeoutSec}s` })).data); };
  const scalar = (d) => { const r = d && d.result && d.result[0]; return r ? Number(r.value[1]) : null; };

  add('getServerInfo', 'Check that VictoriaMetrics answers and report its version and uptime. (Addresses, paths, flags and the configuration are not returned.)', {}, [], async () => {
    const c = api.cfg();
    const h = await api.get('/health', {}, undefined, true);
    const ver = await instant(c, 'vm_app_version'); const up = await instant(c, 'max(vm_app_uptime_seconds)');
    const m = ver.result && ver.result[0] && ver.result[0].metric;
    return { reachable: true, healthy: h.ok && /^\s*OK\s*$/i.test(h.text), version: m ? m.short_version || null : null, uptime_seconds: scalar(up) };
  });

  add('getMyProfile', 'How the sidecar reaches VictoriaMetrics and what the operator allows: the login name (if any), the query limits, and how many jobs, label pairs and label names the operator hid. NOTE: VictoriaMetrics has no roles or users - every login can query every series; the sidecar enforces the hide-list itself and sends read requests only.', {}, [], async () => {
    const c = api.cfg();
    return { login: c.user || null, role: 'none (VictoriaMetrics has no roles or users; the sidecar only sends read requests and enforces the hide-list itself)',
      hidden: { jobs: c.hiddenJobs.size, label_pairs: c.hiddenPairs.length, label_names: c.hiddenLabels.size, built_in: ['the flag metric (command line flags and paths)', 'the path label of the disk metrics (data directory)'] },
      limits: { max_range_hours: c.maxRangeSec / 3600, min_step_seconds: c.minStep, max_points_per_series: c.maxPoints, max_series: c.maxSeries, query_timeout_seconds: c.timeoutSec } };
  });

  add('getStorageStats', 'Storage and load figures of VictoriaMetrics taken from its own metrics (when the instance scrapes itself and the operator did not hide that job): data size, stored rows, active series, new series created, free disk space, memory, slow queries. (Paths and flags are not returned.)', {}, [], async () => {
    const c = api.cfg();
    const q = { data_size_bytes: 'sum(vm_data_size_bytes)', stored_rows: 'sum(vm_rows{type=~"storage/.*"})', active_series: 'max(vm_cache_entries{type="storage/hour_metric_ids"})', new_series_created_total: 'max(vm_new_timeseries_created_total)',
      free_disk_bytes: 'min(vm_free_disk_space_bytes)', resident_memory_bytes: 'max(process_resident_memory_bytes)', slow_queries_total: 'max(vm_slow_queries_total)', concurrent_selects: 'max(vm_concurrent_select_current)' };
    const out = {}; await Promise.all(Object.entries(q).map(async ([k, e]) => { out[k] = scalar(await instant(c, e)); }));
    return out;
  });

  add('queryInstant', 'Run an instant PromQL / MetricsQL query (optionally at a past time). Series of jobs / labels the operator hid are never part of the result, also not inside sums. WITH templates are not supported. Costs are capped: a range or subquery longer than the limit, too many series (truncated at 200) and a query timeout.',
    { query: { type: 'string', description: 'PromQL / MetricsQL expression (1-2000 characters), e.g. sum by (job) (rate(http_requests_total[5m]))' }, time: { type: 'string', description: 'evaluation time: unix seconds or RFC 3339 (default now)' } }, ['query'], async (p) => {
      const c = api.cfg(); const time = p.time === undefined ? undefined : v.time(p.time, 'time'); const text = await api.guardQuery(p.query);
      return shapeResult(c, await api.read('/query', { query: text, time, timeout: `${c.timeoutSec}s` }));
    });

  add('queryRange', 'Run a range PromQL / MetricsQL query. start, end and step are required; the window, the step and the number of points are capped by the operator (default max 24 h, min step 15 s, max 1000 points per series, max 200 series). Hidden jobs / labels never appear. WITH templates are not supported.',
    { query: { type: 'string', description: 'PromQL / MetricsQL expression (1-2000 characters)' }, start: { type: 'string', description: 'start: unix seconds or RFC 3339' }, end: { type: 'string', description: 'end: unix seconds or RFC 3339' }, step: { type: 'string', description: 'step: 15s, 1m, 1h or seconds' } }, ['query', 'start', 'end', 'step'], async (p) => {
      const c = api.cfg(); const start = v.time(p.start, 'start'); const end = v.time(p.end, 'end'); const step = v.step(p.step, 'step');
      if (start >= end) throw bad('start must be before end');
      if (end - start > c.maxRangeSec) throw bad(`the window may not be longer than ${c.maxRangeSec / 3600} hours`);
      if (step < c.minStep) throw bad(`step may not be smaller than ${c.minStep} seconds`);
      if ((end - start) / step + 1 > c.maxPoints) throw bad(`too many points: (end - start) / step must be at most ${c.maxPoints}; use a larger step`);
      const text = await api.guardQuery(p.query);
      return shapeResult(c, await api.read('/query_range', { query: text, start, end, step, timeout: `${c.timeoutSec}s` }));
    });

  add('listSeries', 'List the series (label sets) that match one to five selectors such as up{job="api"} in a time window (default the last hour, never longer than the operator limit). Hidden jobs / labels are not listed. At most 200 series.',
    { match: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 5, description: 'series selectors, e.g. ["up", "http_requests_total{code=~\\"5..\\"}"]' }, start: { type: 'string', description: 'window start (unix seconds or RFC 3339), default end - 1 h' }, end: { type: 'string', description: 'window end (default now)' }, limit: { type: 'integer', description: 'series (default 100, max 200)' } }, ['match'], async (p) => {
      const c = api.cfg(); const m = matches(p); if (!m.length) throw bad('match is required');
      const w = window(p, c); const limit = intIn(p, 'limit', 100, 1, c.maxSeries);
      const sel = []; for (const s of m) sel.push(await api.guardQuery(s, { selectorOnly: true }));
      const j = await api.read('/series', { 'match[]': sel, start: w.start, end: w.end, limit: limit + 1 });
      const all = arr(j.data).filter((s) => !api.isHidden(s)); const rows = all.map((s) => api.strip(s)).slice(0, limit);
      return { count: rows.length, series: rows, truncated: all.length > rows.length };
    });

  add('listLabelNames', 'List the label names that exist on visible series (optionally only series that match selectors). Labels the operator hid are not listed.',
    { match: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 5, description: 'optional series selectors' }, start: { type: 'string', description: 'window start (default end - 1 h)' }, end: { type: 'string', description: 'window end (default now)' } }, [], async (p) => {
      const c = api.cfg(); const w = window(p, c); const sel = [];
      for (const s of matches(p)) sel.push(await api.guardQuery(s, { selectorOnly: true }));
      const j = await api.read('/labels', { 'match[]': sel.length ? sel : undefined, start: w.start, end: w.end, limit: TOP + 1 });
      const names = arr(j.data).filter((n) => !c.hiddenLabels.has(n)); return { count: Math.min(names.length, TOP), names: names.slice(0, TOP), truncated: names.length > TOP };
    });

  add('listLabelValues', 'List the values of one label (for example job or instance) on visible series, optionally only on series that match selectors. Hidden jobs and hidden label names never appear. At most 500 values.',
    { label: { type: 'string', description: 'label name, e.g. job, instance, __name__ (metric names)' }, match: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 5, description: 'optional series selectors' }, start: { type: 'string', description: 'window start (default end - 1 h)' }, end: { type: 'string', description: 'window end (default now)' } }, ['label'], async (p) => {
      const c = api.cfg(); const label = v.label(p.label, 'label'); if (c.hiddenLabels.has(label)) throw bad('that label is hidden by the operator');
      const w = window(p, c); const sel = [];
      for (const s of matches(p)) sel.push(await api.guardQuery(s, { selectorOnly: true }));
      const j = await api.read('/label/:name/values', { 'match[]': sel.length ? sel : undefined, start: w.start, end: w.end, limit: TOP + 1 }, label);
      let drop = new Set(); // the data directory shows up as the value of the label path of the disk metrics
      if (label === 'path') drop = new Set(arr((await api.read('/label/:name/values', { 'match[]': DISK_METRIC_SEL, start: w.start, end: w.end, limit: 50 }, 'path')).data));
      const vals = arr(j.data).filter((x) => !drop.has(x) && !(['job', 'scrape_job'].includes(label) && c.hiddenJobs.has(x)) && !c.hiddenPairs.some(([k, val]) => k === label && val === x)).map((x) => clip(x, 200));
      return { label, count: Math.min(vals.length, TOP), values: vals.slice(0, TOP), truncated: vals.length > TOP };
    });

  add('listJobs', 'List the jobs (scrape pools) that have series in VictoriaMetrics. Hidden jobs are not listed.', {}, [], async () => {
    const c = api.cfg(); const w = window({}, c);
    const j = await api.read('/label/:name/values', { start: w.start, end: w.end, limit: TOP + 1 }, 'job');
    const r = arr(j.data).filter((x) => !c.hiddenJobs.has(x)).slice(0, TOP).map((x) => clip(x, 200)); return { count: r.length, jobs: r };
  });

  add('listTargets', 'List the active scrape targets (when VictoriaMetrics scrapes with -promscrape.config): job, instance, labels, health (up / down / unknown), last scrape time and duration, samples, last error. Scrape URLs and discovered labels are not returned; targets of hidden jobs / labels are not listed.',
    { job: { type: 'string', description: 'only this job (scrape pool)' }, health: { type: 'string', enum: ['up', 'down', 'unknown'], description: 'only targets in this state' }, limit: { type: 'integer', description: 'targets (default 100, max 200)' } }, [], async (p) => {
      const c = api.cfg(); const limit = intIn(p, 'limit', 100, 1, 200);
      const job = p.job === undefined ? undefined : v.text(p.job, 'job', 100); const health = p.health === undefined ? undefined : v.oneOf(p.health, 'health', ['up', 'down', 'unknown']);
      const j = await api.get('/targets', { state: 'active' }); // verified live: the scrape_pool parameter is ignored by VictoriaMetrics, the job is matched here
      let rows = arr(j.data && j.data.activeTargets).filter((t) => !api.isHidden(t.labels) && !c.hiddenJobs.has(t.scrapePool) && (job === undefined || t.scrapePool === job) && (!health || t.health === health));
      const total = rows.length; rows = rows.slice(0, limit).map((t) => ({ job: t.labels && t.labels.job, instance: t.labels && t.labels.instance, labels: api.strip(t.labels), health: t.health, last_scrape: t.lastScrape, last_scrape_duration_seconds: t.lastScrapeDuration, samples: t.lastSamplesScraped,
        last_error: t.lastError && !api.mentionsHidden(t.lastError) ? clip(scrub(t.lastError), 200) : (t.lastError ? '(hidden)' : '') }));
      return { count: rows.length, truncated: total > rows.length, targets: rows };
    });

  add('searchMetrics', 'Find metric names that match a regular expression (anchored, e.g. "http_.*_total"). Metrics that exist only in hidden jobs / labels are not listed. At most 200 names.',
    { pattern: { type: 'string', description: 'regular expression for the metric name (1-100 characters), e.g. node_cpu.*' }, limit: { type: 'integer', description: 'names (default 100, max 200)' } }, ['pattern'], async (p) => {
      const c = api.cfg(); const limit = intIn(p, 'limit', 100, 1, 200); const re = v.text(p.pattern, 'pattern', 100);
      if (!/^[A-Za-z0-9_:.*+?|()\[\]^$\\-]+$/.test(re)) throw bad('pattern may contain only letters, digits and the regex characters . * + ? | ( ) [ ] ^ $ \\ -');
      try { new RegExp(re); } catch (_e) { throw bad('pattern is not a valid regular expression'); }
      if (api.mentionsHidden(re)) throw bad('the pattern mentions something the operator hid');
      const w = window({}, c); const sel = await api.guardQuery(`{__name__=~${JSON.stringify(re)}}`, { selectorOnly: true });
      const j = await api.read('/label/:name/values', { 'match[]': sel, start: w.start, end: w.end, limit: limit + 1 }, '__name__');
      const names = arr(j.data).map((x) => clip(x, 200)); return { count: Math.min(names.length, limit), metrics: names.slice(0, limit), truncated: names.length > limit };
    });

  add('getTopMetricsBySeries', 'The metrics with the most series right now (cardinality), counted over VISIBLE series only - series of hidden jobs / labels are not counted. Up to 50; can be slow on very large installations (query timeout applies).',
    { limit: { type: 'integer', description: 'metrics (default 20, max 50)' } }, [], async (p) => {
      const c = api.cfg(); const n = intIn(p, 'limit', 20, 1, 50);
      const d = await instant(c, `topk(${n}, count by (__name__) ({__name__=~".+"}))`);
      const rows = arr(d.result).map((r) => ({ metric: r.metric.__name__, series: Number(r.value[1]) })).sort((a, b) => b.series - a.series).slice(0, n);
      return { count: rows.length, metrics: rows };
    });

  add('getMetricMetadata', 'Metric metadata (type, help text) of the metrics VictoriaMetrics has seen, optionally for one metric name. Metrics that exist only in hidden jobs / labels are not listed. At most 200 metrics.',
    { metric: { type: 'string', description: 'metric name, e.g. http_requests_total' }, limit: { type: 'integer', description: 'metrics (default 100, max 200)' } }, [], async (p) => {
      const c = api.cfg(); const limit = intIn(p, 'limit', 100, 1, 200);
      const metric = p.metric === undefined ? undefined : v.text(p.metric, 'metric', 200);
      if (metric !== undefined && !/^[A-Za-z_:][A-Za-z0-9_:.]*$/.test(metric)) throw bad('metric must be a metric name');
      const w = window({}, c);
      // /api/v1/metadata ignores the hide filter (verified live: it lists a hidden job's metric): keep only names that have a VISIBLE series
      const vis = await api.read('/label/:name/values', { 'match[]': metric ? `{__name__=${JSON.stringify(metric)}}` : api.baseSelector(), start: w.start, end: w.end, limit: 5000 }, '__name__');
      const visible = new Set(arr(vis.data));
      const j = await api.get('/metadata', { metric, limit: 5000 });
      const rows = [];
      for (const [name, list] of Object.entries((j && j.data) || {})) {
        if (!visible.has(name)) continue;
        const e = arr(list)[0] || {}; rows.push({ metric: name, type: e.type, help: api.mentionsHidden(e.help) ? '(hidden)' : clip(e.help, 300), unit: e.unit || '' });
      }
      rows.sort((a, b) => (a.metric < b.metric ? -1 : a.metric > b.metric ? 1 : 0)); const out = rows.slice(0, limit);
      return { count: out.length, truncated: rows.length > out.length, metrics: out };
    });

  return T;
}

module.exports = { tools };
