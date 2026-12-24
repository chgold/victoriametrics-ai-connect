'use strict';
/**
 * VictoriaMetrics AI Connect - Servio sidecar for VictoriaMetrics (single-node time-series database), over its Prometheus-compatible HTTP API.
 *
 * 2.0.0 is a rewrite (Deep Research round 456, 2026-12-24). 1.x had no inbound auth (anyone who reached the port could run any query, import samples, DELETE series, read the command line flags and EXPORT every
 * series), listened on 0.0.0.0, took the delete authKey from the caller, and returned raw upstream answers. VictoriaMetrics has no roles, so the isolation is enforced here. Now:
 *   - inbound: OAuth 2 + PKCE, scope check, per-user rate limit, 127.0.0.1 bind (servio-sidecar-kit 1.2.0, vendored in src/lib);
 *   - upstream: src/services/vmApi.js + metricsql.js - GET only to 8 allow-listed paths, final URL re-checked, timeouts, size caps, operator hide-list for jobs / label pairs / label names enforced SERVER SIDE through
 *     extra_filters[] (no parse_query exists to verify a rewrite) with a canary that fails closed, cost caps (range, step, points, series, timeout), the login in memory only;
 *   - core = 13 READ tools (src/tools.js). Importing, deleting, snapshots, export and reload: Pro.
 * Run: VICTORIAMETRICS_URL=... [VICTORIAMETRICS_USERNAME=... VICTORIAMETRICS_PASSWORD=...] [VICTORIAMETRICS_HIDDEN_JOBS=a,b VICTORIAMETRICS_HIDDEN_PAIRS=team=finance VICTORIAMETRICS_HIDDEN_LABELS=customer_email]
 *      SERVIO_PUBLIC_URL=https://... SERVIO_USERS_FILE=... node src/index.js   (listens on 127.0.0.1:${PORT:-3284})
 */
const express = require('express');
const { createServio, listen } = require('./lib/servio-sidecar-kit');
const { createClient } = require('./services/vmApi');
const { tools } = require('./tools');

const PORT = 3284;

function createApp(opts = {}) {
  const api = opts.api || createClient(opts.upstreamEnv || process.env);
  const servio = createServio({
    slug: 'victoriametrics-ai-connect',
    name: 'VictoriaMetrics AI Connect',
    version: require('../package.json').version,
    description: 'VictoriaMetrics time-series database (PromQL / MetricsQL queries with cost caps, series, labels, targets, metadata, cardinality) as read-only Servio tools with an operator hide-list',
    tools: tools(api),
    port: PORT,
    env: opts.env,
    dataDir: opts.dataDir,
    users: opts.users,
    clients: opts.clients,
    execute: async (tool, params) => tool.handler(params || {}),
  });
  return servio.mount(express(), express);
}

if (require.main === module) {
  listen(createApp(), { port: Number(process.env.PORT || PORT), label: 'VictoriaMetrics AI Connect' });
}

module.exports = { createApp };
